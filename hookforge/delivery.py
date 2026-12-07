"""Reliable webhook forwarding, retry scheduler, SSE event broker, and sample payloads."""

from __future__ import annotations

import json
import queue
import shlex
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from hookforge.db import Database
from hookforge.ssrf import NoRedirectHandler, validate_target_url


class EventBroker:
    """Thread-safe per-workspace SSE pub/sub broker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: Dict[str, List[queue.Queue]] = {}

    def subscribe(self, workspace_id: str) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.setdefault(workspace_id, []).append(q)
        return q

    def unsubscribe(self, workspace_id: str, q: queue.Queue) -> None:
        with self._lock:
            subs = self._subscribers.get(workspace_id)
            if subs and q in subs:
                subs.remove(q)
                if not subs:
                    self._subscribers.pop(workspace_id, None)

    def publish(self, workspace_id: str, event_type: str, payload: Dict[str, Any]) -> None:
        message = {"type": event_type, "data": payload, "ts": int(time.time())}
        with self._lock:
            subs = list(self._subscribers.get(workspace_id, ()))
        for q in subs:
            try:
                q.put_nowait(message)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(message)
                except Exception:
                    pass


def compute_backoff_seconds(attempt_number: int) -> int:
    """Exponential retry backoff: 5s, 15s, 45s, 135s..."""
    return min(300, 5 * (3 ** max(0, attempt_number - 1)))


def deliver_event(
    db: Database,
    event_id: str,
    broker: Optional[EventBroker] = None,
    timeout: float = 8.0,
    is_replay: bool = False,
    ssrf_validator: Optional[Callable[[str], Any]] = None,
    http_sender: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, Dict[str, str], str]]] = None,
) -> Optional[Dict[str, Any]]:
    """Forward a stored webhook event to its endpoint's target URL with SSRF safety & retry/DLQ handling."""
    event = db.get_event_internal(event_id)
    if not event:
        return None

    target_url = (event.get("endpoint_target_url") or "").strip()
    workspace_id = event["workspace_id"]
    attempt_number = int(event.get("attempt_count") or 0) + 1
    max_retries = int(event.get("endpoint_max_retries") if event.get("endpoint_max_retries") is not None else 3)

    if not target_url:
        return {
            "event": event,
            "delivery": None,
            "skipped": True,
            "reason": "Endpoint is in inspect-only mode (no target_url configured).",
        }

    # 1. Strict SSRF validation
    validator = ssrf_validator or validate_target_url
    ssrf_res = validator(target_url)
    if not ssrf_res.allowed:
        delivery = db.record_delivery(
            event_id=event_id,
            workspace_id=workspace_id,
            attempt_number=attempt_number,
            target_url=target_url,
            delivery_status="blocked",
            http_status=None,
            response_headers={},
            response_body="",
            error_message=f"SSRF_BLOCKED: {ssrf_res.reason}",
            duration_ms=0,
            new_event_status="dlq",
            next_retry_at=None,
        )
        updated = db.get_event(workspace_id, event_id)
        if broker and updated:
            broker.publish(workspace_id, "delivery", {"event": updated, "delivery": delivery})
        return {"event": updated, "delivery": delivery}

    # 2. Prepare outbound headers (preserve safe original headers + add HookForge metadata)
    skip_headers = {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "accept-encoding",
        "cookie",
        "authorization",
    }
    forward_headers: Dict[str, str] = {}
    for k, v in (event.get("headers") or {}).items():
        if k.lower() not in skip_headers:
            forward_headers[k] = str(v)

    forward_headers["Content-Type"] = event.get("content_type") or "application/json"
    forward_headers["User-Agent"] = "HookForge-Relay/1.0"
    forward_headers["X-HookForge-Event-Id"] = event_id
    forward_headers["X-HookForge-Attempt"] = str(attempt_number)
    forward_headers["X-HookForge-Signature-Status"] = event.get("signature_status", "unconfigured")
    if is_replay:
        forward_headers["X-HookForge-Replay"] = "true"

    body_bytes = (event.get("raw_body") or "").encode("utf-8")

    # 3. Execute HTTP POST (redirects disabled)
    started = time.perf_counter()
    http_status: Optional[int] = None
    resp_headers: Dict[str, str] = {}
    resp_body = ""
    error_message = ""
    succeeded = False
    retryable = False

    try:
        if http_sender is not None:
            http_status, resp_headers, resp_body = http_sender(target_url, body_bytes, forward_headers, timeout)
        else:
            opener = urllib.request.build_opener(NoRedirectHandler())
            req = urllib.request.Request(target_url, data=body_bytes, headers=forward_headers, method="POST")
            with opener.open(req, timeout=timeout) as resp:
                http_status = int(resp.status)
                resp_headers = {k: v for k, v in resp.headers.items()}
                resp_body = resp.read(16384).decode("utf-8", errors="replace")

        if http_status is not None and 200 <= http_status < 300:
            succeeded = True
        elif http_status is not None and (http_status >= 500 or http_status == 429):
            retryable = True
            error_message = f"Upstream returned HTTP {http_status}"
        else:
            error_message = f"Upstream rejected request with HTTP {http_status}"
    except urllib.error.HTTPError as exc:
        http_status = int(exc.code)
        try:
            resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            resp_body = exc.read(16384).decode("utf-8", errors="replace")
        except Exception:
            pass
        if http_status >= 500 or http_status == 429:
            retryable = True
            error_message = f"Upstream HTTP {http_status}"
        else:
            error_message = f"Upstream HTTP {http_status} (non-retryable)"
    except Exception as exc:
        retryable = True
        error_message = f"Network/Timeout error: {exc}"

    duration_ms = max(1, int((time.perf_counter() - started) * 1000))

    # 4. Determine next state (delivered vs retrying vs dlq)
    if succeeded:
        delivery_status = "success"
        new_event_status = "delivered"
        next_retry_at = None
    elif retryable and not is_replay and attempt_number <= max_retries:
        delivery_status = "failed"
        new_event_status = "retrying"
        next_retry_at = int(time.time()) + compute_backoff_seconds(attempt_number)
    else:
        delivery_status = "failed"
        new_event_status = "dlq"
        next_retry_at = None

    delivery = db.record_delivery(
        event_id=event_id,
        workspace_id=workspace_id,
        attempt_number=attempt_number,
        target_url=target_url,
        delivery_status=delivery_status,
        http_status=http_status,
        response_headers=resp_headers,
        response_body=resp_body,
        error_message=error_message,
        duration_ms=duration_ms,
        new_event_status=new_event_status,
        next_retry_at=next_retry_at,
    )
    updated = db.get_event(workspace_id, event_id)
    if broker and updated:
        broker.publish(workspace_id, "delivery", {"event": updated, "delivery": delivery})
    return {"event": updated, "delivery": delivery}


class RetryWorker:
    """Background daemon worker that processes due webhook retries."""

    def __init__(
        self,
        db: Database,
        broker: EventBroker,
        poll_interval: float = 1.0,
        timeout: float = 8.0,
    ) -> None:
        self.db = db
        self.broker = broker
        self.poll_interval = poll_interval
        self.timeout = timeout
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="hookforge-retry-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                due_ids = self.db.get_due_retry_event_ids(limit=10)
                for ev_id in due_ids:
                    if self._stop.is_set():
                        break
                    deliver_event(self.db, ev_id, broker=self.broker, timeout=self.timeout)
            except Exception:
                pass
            self._stop.wait(self.poll_interval)


def build_curl_command(event: Dict[str, Any], public_url: str) -> str:
    """Build a copy-ready cURL command to reproduce an ingested webhook event."""
    url = f"{public_url.rstrip('/')}{event.get('path', '')}"
    parts = [f"curl -X {shlex.quote(event.get('method', 'POST'))} {shlex.quote(url)}"]
    skip = {"host", "content-length", "connection", "accept-encoding"}
    for k, v in (event.get("headers") or {}).items():
        if k.lower() in skip:
            continue
        parts.append(f"  -H {shlex.quote(f'{k}: {v}')}")
    raw_body = event.get("raw_body") or ""
    if raw_body:
        parts.append(f"  --data-raw {shlex.quote(raw_body)}")
    return " \\\n".join(parts)


def sample_payload_for_provider(provider: str) -> Dict[str, Any]:
    """Generate realistic B2B webhook payloads for testing & homepage interactive demo."""
    provider = (provider or "stripe").lower()
    now = int(time.time())
    rid = secrets.token_hex(6)

    if provider == "stripe":
        return {
            "id": f"evt_1Q{rid}",
            "object": "event",
            "api_version": "2024-06-20",
            "created": now,
            "type": "invoice.payment_succeeded",
            "livemode": True,
            "data": {
                "object": {
                    "id": f"in_{rid}",
                    "customer": f"cus_{secrets.token_hex(4)}",
                    "customer_email": "billing@acme-corp.io",
                    "amount_paid": 4900,
                    "currency": "usd",
                    "subscription": f"sub_{secrets.token_hex(4)}",
                    "status": "paid",
                }
            },
        }
    if provider == "github":
        return {
            "ref": "refs/heads/main",
            "before": secrets.token_hex(20),
            "after": secrets.token_hex(20),
            "repository": {
                "id": 89123456,
                "full_name": "acme-inc/payments-api",
                "private": True,
                "default_branch": "main",
            },
            "pusher": {"name": "maya-chen", "email": "maya@acme-inc.dev"},
            "head_commit": {
                "id": secrets.token_hex(20),
                "message": "feat(webhooks): enforce idempotency keys on invoice sync",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            },
        }
    if provider == "shopify":
        return {
            "id": 5849201847192,
            "order_number": 10482,
            "email": "ops@nordicgoods.co",
            "total_price": "189.00",
            "currency": "USD",
            "financial_status": "paid",
            "fulfillment_status": None,
            "line_items": [
                {"sku": "PRO-ANNUAL-01", "title": "Studio Ergonomic Lamp", "quantity": 1, "price": "189.00"}
            ],
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        }
    if provider == "standard":
        return {
            "type": "subscription.active",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "data": {
                "id": f"sub_polar_{rid}",
                "organization_id": "5211fb23-3163-4838-8d71-3ec64a02b563",
                "product_name": "HookForge Pro",
                "amount": 1900,
                "currency": "usd",
                "recurring_interval": "month",
                "customer_email": "cto@linear-stack.dev",
            },
        }
    return {
        "event": "order.completed",
        "event_id": f"custom_{rid}",
        "timestamp": now,
        "payload": {
            "account_id": f"acct_{secrets.token_hex(4)}",
            "plan": "team",
            "seats": 8,
            "amount_cents": 4900,
        },
    }
