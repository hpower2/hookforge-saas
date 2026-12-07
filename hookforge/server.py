"""HookForge HTTP Server — Multi-tenant API, Webhook Ingestion, SSE Stream & Static UI."""

from __future__ import annotations

import json
import mimetypes
import os
import queue
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from hookforge import __version__
from hookforge.auth import (
    build_clear_session_cookie,
    build_session_cookie,
    extract_session_token,
    generate_session_token,
    hash_password,
    hash_session_token,
    verify_password,
)
from hookforge.config import Config
from hookforge.db import Database
from hookforge.delivery import (
    EventBroker,
    RetryWorker,
    build_curl_command,
    deliver_event,
    sample_payload_for_provider,
)
from hookforge.signatures import SUPPORTED_PROVIDERS, generate_signature_headers, verify_signature
from hookforge.ssrf import validate_target_url

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def _log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


class HookForgeApp:
    """Application container holding config, SQLite WAL DB, SSE broker, and retry worker."""

    def __init__(
        self,
        config: Config,
        ssrf_validator: Optional[Callable[[str], Any]] = None,
        http_sender: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, Dict[str, str], str]]] = None,
    ) -> None:
        self.config = config
        self.db = Database(config.db_path)
        self.broker = EventBroker()
        self.ssrf_validator = ssrf_validator
        self.http_sender = http_sender
        self.retry_worker = RetryWorker(
            self.db,
            self.broker,
            poll_interval=config.retry_poll_interval,
            timeout=config.delivery_timeout_seconds,
        )

    def start_background_workers(self) -> None:
        self.retry_worker.start()

    def close(self) -> None:
        self.retry_worker.stop()
        self.db.close()


class HookForgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int], app: HookForgeApp) -> None:
        self.app = app
        super().__init__(server_address, HookForgeHandler)


class HookForgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        _log(f"{self.address_string()} {format % args}")

    @property
    def app(self) -> HookForgeApp:
        return self.server.app  # type: ignore[attr-defined]

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------
    def _is_https(self) -> bool:
        proto = self.headers.get("X-Forwarded-Proto", "").lower()
        if proto == "https":
            return True
        return self.app.config.public_url.startswith("https://") and not self.app.config.allow_insecure_cookies

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

    def _send_json(
        self,
        data: Any,
        status: int = HTTPStatus.OK,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if int(status) >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        status: int = HTTPStatus.OK,
        cache_control: str = "no-cache",
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache_control)
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _serve_static_file(self, rel_path: str, cache_control: str = "public, max-age=300") -> None:
        try:
            resolved = (STATIC_DIR / rel_path).resolve()
            if not str(resolved).startswith(str(STATIC_DIR.resolve()) + os.sep) and resolved != STATIC_DIR.resolve():
                self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
                return
            if not resolved.is_file():
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return
            content_type, _ = mimetypes.guess_type(str(resolved))
            if not content_type:
                content_type = "application/octet-stream"
            if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
                content_type = f"{content_type}; charset=utf-8"
            self._send_bytes(resolved.read_bytes(), content_type, HTTPStatus.OK, cache_control=cache_control)
        except Exception as exc:
            self._send_json({"error": f"Failed to read asset: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def _read_raw_body(self) -> Optional[bytes]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length < 0 or length > self.app.config.max_body_bytes:
            self._send_json(
                {"error": f"Payload exceeds max limit ({self.app.config.max_body_bytes} bytes)."},
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return None
        return self.rfile.read(length) if length > 0 else b""

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        raw = self._read_raw_body()
        if raw is None:
            return None
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                self._send_json({"error": "JSON body must be an object."}, HTTPStatus.BAD_REQUEST)
                return None
            return parsed
        except Exception:
            self._send_json({"error": "Invalid JSON body."}, HTTPStatus.BAD_REQUEST)
            return None

    def _get_session(self) -> Optional[Dict[str, Any]]:
        raw_token = extract_session_token(self.headers.get("Cookie"))
        if not raw_token:
            return None
        return self.app.db.get_session(hash_session_token(raw_token))

    def _require_session(self) -> Optional[Dict[str, Any]]:
        sess = self._get_session()
        if not sess:
            self._send_json({"error": "Authentication required."}, HTTPStatus.UNAUTHORIZED)
            return None
        return sess

    def _client_ip(self) -> str:
        cf_ip = self.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _public_config(self) -> Dict[str, Any]:
        return {
            "public_url": self.app.config.public_url,
            "polar_org_id": self.app.config.polar_org_id,
            "polar_pro_checkout_url": self.app.config.polar_pro_checkout_url,
            "polar_team_checkout_url": self.app.config.polar_team_checkout_url,
            "version": __version__,
        }

    # ------------------------------------------------------------------
    # HTTP Methods
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/":
            self._serve_static_file("landing.html", cache_control="no-cache")
            return
        if path in ("/app", "/app/"):
            self._serve_static_file("app.html", cache_control="no-cache")
            return
        if path == "/health":
            self._send_json({"status": "ok", "service": "hookforge", "version": __version__})
            return
        if path == "/api/config":
            self._send_json(self._public_config())
            return
        if path.startswith("/static/"):
            self._serve_static_file(path[len("/static/") :])
            return

        if path == "/api/auth/me":
            sess = self._get_session()
            if not sess:
                self._send_json({"authenticated": False, "config": self._public_config()})
                return
            self._send_json(
                {
                    "authenticated": True,
                    "user": {
                        "id": sess["user_id"],
                        "email": sess["email"],
                        "name": sess["user_name"],
                        "plan": sess["user_plan"],
                    },
                    "workspace": {
                        "id": sess["workspace_id"],
                        "name": sess["workspace_name"],
                        "slug": sess["workspace_slug"],
                        "plan": sess["workspace_plan"],
                    },
                    "config": self._public_config(),
                }
            )
            return

        if path == "/api/stats":
            sess = self._require_session()
            if not sess:
                return
            self._send_json(self.app.db.get_workspace_stats(sess["workspace_id"]))
            return

        if path == "/api/endpoints":
            sess = self._require_session()
            if not sess:
                return
            endpoints = self.app.db.list_endpoints(sess["workspace_id"])
            for ep in endpoints:
                ep["ingest_url"] = f"{self.app.config.public_url}/in/{ep['source_token']}"
            self._send_json({"endpoints": endpoints})
            return

        if path == "/api/events":
            sess = self._require_session()
            if not sess:
                return
            endpoint_id = query.get("endpoint_id", [None])[0]
            status = query.get("status", [None])[0]
            sig_status = query.get("signature_status", [None])[0]
            q = query.get("q", [None])[0]
            try:
                limit = int(query.get("limit", ["80"])[0])
            except ValueError:
                limit = 80
            events = self.app.db.list_events(
                sess["workspace_id"],
                endpoint_id=endpoint_id,
                status=status,
                signature_status=sig_status,
                query=q,
                limit=limit,
            )
            self._send_json({"events": events})
            return

        if path.startswith("/api/events/"):
            sess = self._require_session()
            if not sess:
                return
            event_id = path[len("/api/events/") :].strip("/")
            if "/" in event_id or not event_id:
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return
            ev = self.app.db.get_event(sess["workspace_id"], event_id)
            if not ev:
                self._send_json({"error": "Event not found."}, HTTPStatus.NOT_FOUND)
                return
            deliveries = self.app.db.list_deliveries(sess["workspace_id"], event_id)
            curl_cmd = build_curl_command(ev, self.app.config.public_url)
            self._send_json({"event": ev, "deliveries": deliveries, "curl": curl_cmd})
            return

        if path == "/api/stream":
            self._handle_sse_stream()
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # 1. Public live webhook ingestion: POST /in/<source_token>
        if path.startswith("/in/"):
            source_token = path[len("/in/") :].strip("/")
            self._handle_ingest(source_token)
            return

        # 2. Public interactive landing-page simulator
        if path == "/api/demo/simulate":
            self._handle_demo_simulate()
            return

        # 3. Auth routes
        if path == "/api/auth/register":
            self._handle_register()
            return
        if path == "/api/auth/login":
            self._handle_login()
            return
        if path == "/api/auth/logout":
            self._handle_logout()
            return

        # 4. Authenticated workspace routes
        if path == "/api/endpoints":
            self._handle_create_endpoint()
            return

        if path.startswith("/api/endpoints/") and path.endswith("/test"):
            ep_id = path[len("/api/endpoints/") : -len("/test")].strip("/")
            self._handle_fire_test_event(ep_id)
            return

        if path.startswith("/api/events/") and path.endswith("/replay"):
            ev_id = path[len("/api/events/") : -len("/replay")].strip("/")
            self._handle_replay_event(ev_id)
            return

        if path == "/api/dlq/replay":
            self._handle_bulk_dlq_replay()
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/endpoints/"):
            ep_id = path[len("/api/endpoints/") :].strip("/")
            self._handle_update_endpoint(ep_id)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/endpoints/"):
            ep_id = path[len("/api/endpoints/") :].strip("/")
            sess = self._require_session()
            if not sess:
                return
            deleted = self.app.db.delete_endpoint(sess["workspace_id"], ep_id)
            if not deleted:
                self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)
                return
            self._send_json({"deleted": True, "id": ep_id})
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    # ------------------------------------------------------------------
    # Route Handlers
    # ------------------------------------------------------------------
    def _handle_register(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        email = str(body.get("email", "")).strip().lower()
        name = str(body.get("name", "")).strip()
        password = str(body.get("password", ""))
        workspace_name = str(body.get("workspace_name", "")).strip() or None

        if not email or "@" not in email or "." not in email.split("@")[-1]:
            self._send_json({"error": "Please enter a valid email address."}, HTTPStatus.BAD_REQUEST)
            return
        if len(name) < 2:
            self._send_json({"error": "Please enter your name (at least 2 characters)."}, HTTPStatus.BAD_REQUEST)
            return
        if len(password) < 8:
            self._send_json({"error": "Password must be at least 8 characters."}, HTTPStatus.BAD_REQUEST)
            return

        pw_hash = hash_password(password)
        try:
            created = self.app.db.create_user_and_workspace(email, name, pw_hash, workspace_name)
        except sqlite3.IntegrityError:
            self._send_json({"error": "An account with this email already exists."}, HTTPStatus.CONFLICT)
            return

        raw_tok, tok_hash = generate_session_token()
        self.app.db.create_session(
            tok_hash,
            created["user"]["id"],
            created["workspace"]["id"],
            self.app.config.session_ttl_seconds,
        )
        cookie = build_session_cookie(raw_tok, self.app.config.session_ttl_seconds, secure=self._is_https())
        self._send_json(
            {"user": created["user"], "workspace": created["workspace"], "config": self._public_config()},
            status=HTTPStatus.CREATED,
            extra_headers={"Set-Cookie": cookie},
        )

    def _handle_login(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))
        user = self.app.db.get_user_by_email(email)
        if not user or not verify_password(password, user["password_hash"]):
            self._send_json({"error": "Invalid email or password."}, HTTPStatus.UNAUTHORIZED)
            return
        ws = self.app.db.get_workspace_for_user(user["id"])
        if not ws:
            self._send_json({"error": "Workspace not found."}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        raw_tok, tok_hash = generate_session_token()
        self.app.db.create_session(tok_hash, user["id"], ws["id"], self.app.config.session_ttl_seconds)
        cookie = build_session_cookie(raw_tok, self.app.config.session_ttl_seconds, secure=self._is_https())
        self._send_json(
            {
                "user": {"id": user["id"], "email": user["email"], "name": user["name"], "plan": user["plan"]},
                "workspace": {"id": ws["id"], "name": ws["name"], "slug": ws["slug"], "plan": ws["plan"]},
                "config": self._public_config(),
            },
            extra_headers={"Set-Cookie": cookie},
        )

    def _handle_logout(self) -> None:
        raw_token = extract_session_token(self.headers.get("Cookie"))
        if raw_token:
            self.app.db.delete_session(hash_session_token(raw_token))
        cookie = build_clear_session_cookie(secure=self._is_https())
        self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})

    def _handle_create_endpoint(self) -> None:
        sess = self._require_session()
        if not sess:
            return
        body = self._read_json_body()
        if body is None:
            return
        name = str(body.get("name", "")).strip()
        provider = str(body.get("provider", "stripe")).strip().lower()
        signing_secret = body.get("signing_secret")
        target_url = str(body.get("target_url", "")).strip()
        max_retries = body.get("max_retries", 3)

        if not name:
            self._send_json({"error": "Endpoint name is required."}, HTTPStatus.BAD_REQUEST)
            return
        if provider not in SUPPORTED_PROVIDERS:
            self._send_json(
                {"error": f"Unsupported provider. Choose one of: {', '.join(SUPPORTED_PROVIDERS)}"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        if target_url:
            validator = self.app.ssrf_validator or validate_target_url
            check = validator(target_url)
            if not check.allowed:
                self._send_json({"error": f"Target URL rejected by SSRF guard: {check.reason}"}, HTTPStatus.BAD_REQUEST)
                return

        ep = self.app.db.create_endpoint(
            workspace_id=sess["workspace_id"],
            name=name,
            provider=provider,
            signing_secret=str(signing_secret) if signing_secret is not None else None,
            target_url=target_url,
            max_retries=int(max_retries),
        )
        ep["ingest_url"] = f"{self.app.config.public_url}/in/{ep['source_token']}"
        self._send_json({"endpoint": ep}, HTTPStatus.CREATED)

    def _handle_update_endpoint(self, ep_id: str) -> None:
        sess = self._require_session()
        if not sess:
            return
        body = self._read_json_body()
        if body is None:
            return
        if "provider" in body and str(body["provider"]).lower() not in SUPPORTED_PROVIDERS:
            self._send_json({"error": "Unsupported provider."}, HTTPStatus.BAD_REQUEST)
            return
        if "target_url" in body and str(body["target_url"]).strip():
            validator = self.app.ssrf_validator or validate_target_url
            check = validator(str(body["target_url"]).strip())
            if not check.allowed:
                self._send_json({"error": f"Target URL rejected by SSRF guard: {check.reason}"}, HTTPStatus.BAD_REQUEST)
                return

        ep = self.app.db.update_endpoint(sess["workspace_id"], ep_id, body)
        if not ep:
            self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)
            return
        ep["ingest_url"] = f"{self.app.config.public_url}/in/{ep['source_token']}"
        self._send_json({"endpoint": ep})

    def _handle_ingest(self, source_token: str) -> None:
        ep = self.app.db.get_endpoint_by_token(source_token)
        if not ep or not ep.get("enabled"):
            self._send_json({"error": "Webhook endpoint not found or disabled."}, HTTPStatus.NOT_FOUND)
            return

        raw_bytes = self._read_raw_body()
        if raw_bytes is None:
            return

        headers_dict = {k: v for k, v in self.headers.items()}
        sig_res = verify_signature(
            provider=ep["provider"],
            secret=ep["signing_secret"],
            headers=headers_dict,
            raw_body=raw_bytes,
        )
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        content_type = self.headers.get("Content-Type", "application/json")
        has_target = bool((ep.get("target_url") or "").strip())

        ev = self.app.db.create_event(
            workspace_id=ep["workspace_id"],
            endpoint_id=ep["id"],
            method="POST",
            path=f"/in/{source_token}",
            source_ip=self._client_ip(),
            headers=headers_dict,
            raw_body=raw_text,
            content_type=content_type,
            signature_status=sig_res.status,
            signature_detail=sig_res.detail,
            initial_status="retrying" if has_target else "received",
        )
        self.app.broker.publish(ep["workspace_id"], "event", {"event": ev})

        if has_target:
            # Dispatch immediate async forwarding so ingestion stays sub-10ms
            t = threading.Thread(
                target=deliver_event,
                kwargs={
                    "db": self.app.db,
                    "event_id": ev["id"],
                    "broker": self.app.broker,
                    "timeout": self.app.config.delivery_timeout_seconds,
                    "ssrf_validator": self.app.ssrf_validator,
                    "http_sender": self.app.http_sender,
                },
                daemon=True,
            )
            t.start()

        self._send_json(
            {
                "accepted": True,
                "event_id": ev["id"],
                "signature_status": sig_res.status,
                "signature_detail": sig_res.detail,
                "status": ev["status"],
            },
            HTTPStatus.ACCEPTED,
        )

    def _handle_fire_test_event(self, ep_id: str) -> None:
        sess = self._require_session()
        if not sess:
            return
        ep = self.app.db.get_endpoint(sess["workspace_id"], ep_id)
        if not ep:
            self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)
            return
        body = self._read_json_body()
        if body is None:
            return
        tamper = bool(body.get("tamper", False))
        payload_obj = body.get("payload") or sample_payload_for_provider(ep["provider"])
        raw_text = json.dumps(payload_obj, separators=(",", ":"))
        raw_bytes = raw_text.encode("utf-8")

        headers_dict: Dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": f"HookForge-Simulator/{ep['provider']}",
            "X-HookForge-Test": "true",
        }
        headers_dict.update(
            generate_signature_headers(ep["provider"], ep["signing_secret"], raw_bytes, tamper=tamper)
        )
        sig_res = verify_signature(ep["provider"], ep["signing_secret"], headers_dict, raw_bytes)
        has_target = bool((ep.get("target_url") or "").strip())

        ev = self.app.db.create_event(
            workspace_id=ep["workspace_id"],
            endpoint_id=ep["id"],
            method="POST",
            path=f"/in/{ep['source_token']}",
            source_ip=self._client_ip(),
            headers=headers_dict,
            raw_body=raw_text,
            content_type="application/json",
            signature_status=sig_res.status,
            signature_detail=sig_res.detail,
            initial_status="retrying" if has_target else "received",
        )
        self.app.broker.publish(ep["workspace_id"], "event", {"event": ev})

        delivery = None
        if has_target:
            res = deliver_event(
                self.app.db,
                ev["id"],
                broker=self.app.broker,
                timeout=self.app.config.delivery_timeout_seconds,
                ssrf_validator=self.app.ssrf_validator,
                http_sender=self.app.http_sender,
            )
            if res:
                ev = res["event"] or ev
                delivery = res["delivery"]

        self._send_json({"event": ev, "delivery": delivery}, HTTPStatus.CREATED)

    def _handle_replay_event(self, ev_id: str) -> None:
        sess = self._require_session()
        if not sess:
            return
        ev = self.app.db.get_event(sess["workspace_id"], ev_id)
        if not ev:
            self._send_json({"error": "Event not found."}, HTTPStatus.NOT_FOUND)
            return
        res = deliver_event(
            self.app.db,
            ev_id,
            broker=self.app.broker,
            timeout=self.app.config.delivery_timeout_seconds,
            is_replay=True,
            ssrf_validator=self.app.ssrf_validator,
            http_sender=self.app.http_sender,
        )
        deliveries = self.app.db.list_deliveries(sess["workspace_id"], ev_id)
        self._send_json(
            {
                "event": res["event"] if res else ev,
                "delivery": res["delivery"] if res else None,
                "skipped": bool(res.get("skipped")) if res else False,
                "reason": res.get("reason", "") if res else "",
                "deliveries": deliveries,
            }
        )

    def _handle_bulk_dlq_replay(self) -> None:
        sess = self._require_session()
        if not sess:
            return
        body = self._read_json_body()
        if body is None:
            return
        endpoint_id = body.get("endpoint_id")
        dlq_ids = self.app.db.list_dlq_event_ids(sess["workspace_id"], endpoint_id=endpoint_id)
        replayed = 0
        succeeded = 0
        failed = 0
        for ev_id in dlq_ids:
            res = deliver_event(
                self.app.db,
                ev_id,
                broker=self.app.broker,
                timeout=self.app.config.delivery_timeout_seconds,
                is_replay=True,
                ssrf_validator=self.app.ssrf_validator,
                http_sender=self.app.http_sender,
            )
            replayed += 1
            if res and res.get("delivery") and res["delivery"].get("status") == "success":
                succeeded += 1
            else:
                failed += 1
        self._send_json({"replayed": replayed, "succeeded": succeeded, "failed": failed})

    def _handle_demo_simulate(self) -> None:
        """Public interactive landing-page simulator executing real HMAC verification."""
        body = self._read_json_body()
        if body is None:
            return
        provider = str(body.get("provider", "stripe")).strip().lower()
        if provider not in ("stripe", "github", "shopify", "standard"):
            provider = "stripe"
        tamper = bool(body.get("tamper", False))
        simulate_retry = bool(body.get("simulate_retry", False))

        started = time.perf_counter()
        ephemeral_secret = f"whsec_demo_{secrets.token_hex(10)}"
        payload = sample_payload_for_provider(provider)
        raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"{provider.capitalize()}-Webhook/2.0",
        }
        headers.update(generate_signature_headers(provider, ephemeral_secret, raw_bytes, tamper=tamper))
        sig_res = verify_signature(provider, ephemeral_secret, headers, raw_bytes)
        verify_ms = max(1, round((time.perf_counter() - started) * 1000, 2))

        waterfall = []
        if simulate_retry:
            waterfall = [
                {
                    "attempt": 1,
                    "status": "failed",
                    "http_status": 503,
                    "duration_ms": 184,
                    "detail": "Upstream Service Unavailable — scheduled retry in 5s",
                },
                {
                    "attempt": 2,
                    "status": "success",
                    "http_status": 200,
                    "duration_ms": 38,
                    "detail": '{"ok":true,"idempotent":true}',
                },
            ]
        else:
            waterfall = [
                {
                    "attempt": 1,
                    "status": "success" if sig_res.status == "verified" else "blocked",
                    "http_status": 200 if sig_res.status == "verified" else 401,
                    "duration_ms": 29 if sig_res.status == "verified" else 4,
                    "detail": '{"received":true}'
                    if sig_res.status == "verified"
                    else "Rejected: HMAC signature verification failed",
                }
            ]

        self._send_json(
            {
                "event_id": f"evt_demo_{secrets.token_hex(6)}",
                "provider": provider,
                "ingest_url": f"{self.app.config.public_url}/in/wh_live_{provider[:4]}9x2k",
                "signature_status": sig_res.status,
                "signature_detail": sig_res.detail,
                "header_used": sig_res.header_used,
                "verify_ms": verify_ms,
                "headers": headers,
                "payload": payload,
                "waterfall": waterfall,
            }
        )

    def _handle_sse_stream(self) -> None:
        sess = self._require_session()
        if not sess:
            return
        workspace_id = sess["workspace_id"]
        sub_q = self.app.broker.subscribe(workspace_id)

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self._send_security_headers()
        self.end_headers()

        try:
            hello = json.dumps({"workspace_id": workspace_id, "connected": True})
            self.wfile.write(f"event: connected\ndata: {hello}\n\n".encode("utf-8"))
            self.wfile.flush()

            while True:
                try:
                    msg = sub_q.get(timeout=15.0)
                    ev_type = msg.get("type", "message")
                    data_json = json.dumps(msg.get("data", {}), separators=(",", ":"))
                    self.wfile.write(f"event: {ev_type}\ndata: {data_json}\n\n".encode("utf-8"))
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.app.broker.unsubscribe(workspace_id, sub_q)


def create_server(
    config: Config,
    ssrf_validator: Optional[Callable[[str], Any]] = None,
    http_sender: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, Dict[str, str], str]]] = None,
) -> HookForgeHTTPServer:
    app = HookForgeApp(config, ssrf_validator=ssrf_validator, http_sender=http_sender)
    return HookForgeHTTPServer((config.host, config.port), app)
