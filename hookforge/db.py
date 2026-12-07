"""SQLite WAL persistence layer with strict multi-tenant workspace scoping."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    slug TEXT UNIQUE NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    created_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_token TEXT UNIQUE NOT NULL,
    provider TEXT NOT NULL DEFAULT 'stripe',
    signing_secret TEXT NOT NULL DEFAULT '',
    target_url TEXT NOT NULL DEFAULT '',
    max_retries INTEGER NOT NULL DEFAULT 3,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'POST',
    path TEXT NOT NULL,
    source_ip TEXT NOT NULL DEFAULT '',
    headers_json TEXT NOT NULL,
    raw_body TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'application/json',
    signature_status TEXT NOT NULL DEFAULT 'unconfigured',
    signature_detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'received',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER,
    last_http_status INTEGER,
    last_duration_ms INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
    FOREIGN KEY (endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS deliveries (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    target_url TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_endpoints_workspace ON endpoints(workspace_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_token ON endpoints(source_token);
CREATE INDEX IF NOT EXISTS idx_events_workspace_created ON events(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_created ON events(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_retry ON events(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_deliveries_event ON deliveries(event_id, attempt_number ASC);
"""


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _slugify(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in value.lower()).strip("-")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    base = cleaned[:28] or "workspace"
    return f"{base}-{secrets.token_hex(3)}"


class Database:
    """Thread-safe SQLite WAL database wrapper."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    # ------------------------------------------------------------------
    # Users, Workspaces & Sessions
    # ------------------------------------------------------------------
    def create_user_and_workspace(
        self,
        email: str,
        name: str,
        password_hash: str,
        workspace_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = int(time.time())
        user_id = _new_id("usr")
        ws_id = _new_id("ws")
        ws_name = (workspace_name or f"{name}'s Workspace").strip() or "Default Workspace"
        slug = _slugify(ws_name)
        email_norm = email.strip().lower()

        with self._lock:
            self._conn.execute(
                "INSERT INTO users (id, email, name, password_hash, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, email_norm, name.strip(), password_hash, "free", now),
            )
            self._conn.execute(
                "INSERT INTO workspaces (id, owner_id, name, slug, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (ws_id, user_id, ws_name, slug, "free", now),
            )
            # Create a starter production endpoint so the workspace is immediately usable
            ep_id = _new_id("ep")
            source_token = f"wh_{secrets.token_urlsafe(12).replace('-', '').replace('_', '')[:16]}"
            signing_secret = f"whsec_{secrets.token_hex(16)}"
            self._conn.execute(
                """INSERT INTO endpoints
                (id, workspace_id, name, source_token, provider, signing_secret, target_url, max_retries, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ep_id, ws_id, "Stripe Production", source_token, "stripe", signing_secret, "", 3, 1, now),
            )
            self._conn.commit()

        return {
            "user": {"id": user_id, "email": email_norm, "name": name.strip(), "plan": "free", "created_at": now},
            "workspace": {"id": ws_id, "name": ws_name, "slug": slug, "plan": "free", "created_at": now},
            "starter_endpoint_id": ep_id,
        }

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, email, name, password_hash, plan, created_at FROM users WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
            return dict(row) if row else None

    def get_workspace_for_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, owner_id, name, slug, plan, created_at FROM workspaces WHERE owner_id = ? ORDER BY created_at ASC LIMIT 1",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def create_session(self, token_hash: str, user_id: str, workspace_id: str, ttl_seconds: int) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                "INSERT INTO sessions (token_hash, user_id, workspace_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash, user_id, workspace_id, now + ttl_seconds, now),
            )
            self._conn.commit()

    def get_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                """SELECT s.token_hash, s.user_id, s.workspace_id, s.expires_at,
                          u.email, u.name AS user_name, u.plan AS user_plan,
                          w.name AS workspace_name, w.slug AS workspace_slug, w.plan AS workspace_plan
                   FROM sessions s
                   JOIN users u ON u.id = s.user_id
                   JOIN workspaces w ON w.id = s.workspace_id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (token_hash, now),
            ).fetchone()
            return dict(row) if row else None

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            self._conn.commit()

    # ------------------------------------------------------------------
    # Endpoints
    # ------------------------------------------------------------------
    def create_endpoint(
        self,
        workspace_id: str,
        name: str,
        provider: str = "stripe",
        signing_secret: Optional[str] = None,
        target_url: str = "",
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        now = int(time.time())
        ep_id = _new_id("ep")
        source_token = f"wh_{secrets.token_urlsafe(14).replace('-', '').replace('_', '')[:16]}"
        secret_val = signing_secret if signing_secret is not None else (
            f"whsec_{secrets.token_hex(16)}" if provider != "none" else ""
        )
        max_retries = max(0, min(int(max_retries), 10))
        with self._lock:
            self._conn.execute(
                """INSERT INTO endpoints
                (id, workspace_id, name, source_token, provider, signing_secret, target_url, max_retries, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (ep_id, workspace_id, name.strip(), source_token, provider, secret_val, target_url.strip(), max_retries, now),
            )
            self._conn.commit()
        return self.get_endpoint(workspace_id, ep_id)  # type: ignore[return-value]

    def list_endpoints(self, workspace_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT e.*,
                          (SELECT COUNT(*) FROM events ev WHERE ev.endpoint_id = e.id) AS event_count,
                          (SELECT COUNT(*) FROM events ev WHERE ev.endpoint_id = e.id AND ev.status = 'dlq') AS dlq_count
                   FROM endpoints e
                   WHERE e.workspace_id = ?
                   ORDER BY e.created_at DESC""",
                (workspace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_endpoint(self, workspace_id: str, endpoint_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """SELECT e.*,
                          (SELECT COUNT(*) FROM events ev WHERE ev.endpoint_id = e.id) AS event_count,
                          (SELECT COUNT(*) FROM events ev WHERE ev.endpoint_id = e.id AND ev.status = 'dlq') AS dlq_count
                   FROM endpoints e
                   WHERE e.workspace_id = ? AND e.id = ?""",
                (workspace_id, endpoint_id),
            ).fetchone()
            return dict(row) if row else None

    def get_endpoint_by_token(self, source_token: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM endpoints WHERE source_token = ?",
                (source_token,),
            ).fetchone()
            return dict(row) if row else None

    def update_endpoint(self, workspace_id: str, endpoint_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        allowed = {"name", "provider", "signing_secret", "target_url", "max_retries", "enabled"}
        filtered = {k: v for k, v in updates.items() if k in allowed}
        if not filtered:
            return self.get_endpoint(workspace_id, endpoint_id)
        if "max_retries" in filtered:
            filtered["max_retries"] = max(0, min(int(filtered["max_retries"]), 10))
        if "enabled" in filtered:
            filtered["enabled"] = 1 if filtered["enabled"] else 0
        if "name" in filtered:
            filtered["name"] = str(filtered["name"]).strip()
        if "target_url" in filtered:
            filtered["target_url"] = str(filtered["target_url"]).strip()

        cols = ", ".join(f"{k} = ?" for k in filtered.keys())
        vals = list(filtered.values()) + [workspace_id, endpoint_id]
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE endpoints SET {cols} WHERE workspace_id = ? AND id = ?",
                vals,
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_endpoint(workspace_id, endpoint_id)

    def delete_endpoint(self, workspace_id: str, endpoint_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM endpoints WHERE workspace_id = ? AND id = ?",
                (workspace_id, endpoint_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Events & Deliveries
    # ------------------------------------------------------------------
    def create_event(
        self,
        workspace_id: str,
        endpoint_id: str,
        method: str,
        path: str,
        source_ip: str,
        headers: Dict[str, str],
        raw_body: str,
        content_type: str,
        signature_status: str,
        signature_detail: str,
        initial_status: str = "received",
    ) -> Dict[str, Any]:
        now = int(time.time())
        event_id = _new_id("evt")
        with self._lock:
            self._conn.execute(
                """INSERT INTO events
                (id, workspace_id, endpoint_id, method, path, source_ip, headers_json, raw_body,
                 content_type, signature_status, signature_detail, status, attempt_count,
                 next_retry_at, last_http_status, last_duration_ms, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, ?, ?)""",
                (
                    event_id,
                    workspace_id,
                    endpoint_id,
                    method,
                    path,
                    source_ip,
                    json.dumps(headers),
                    raw_body,
                    content_type,
                    signature_status,
                    signature_detail,
                    initial_status,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_event(workspace_id, event_id)  # type: ignore[return-value]

    def list_events(
        self,
        workspace_id: str,
        endpoint_id: Optional[str] = None,
        status: Optional[str] = None,
        signature_status: Optional[str] = None,
        query: Optional[str] = None,
        limit: int = 80,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        clauses = ["ev.workspace_id = ?"]
        params: List[Any] = [workspace_id]

        if endpoint_id:
            clauses.append("ev.endpoint_id = ?")
            params.append(endpoint_id)
        if status:
            clauses.append("ev.status = ?")
            params.append(status)
        if signature_status:
            clauses.append("ev.signature_status = ?")
            params.append(signature_status)
        if query:
            like = f"%{query.strip()}%"
            clauses.append("(ev.id LIKE ? OR ev.raw_body LIKE ? OR ep.name LIKE ?)")
            params.extend([like, like, like])

        where_sql = " AND ".join(clauses)
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""SELECT ev.*, ep.name AS endpoint_name, ep.provider AS endpoint_provider,
                           ep.source_token AS endpoint_token, ep.target_url AS endpoint_target_url
                    FROM events ev
                    JOIN endpoints ep ON ep.id = ev.endpoint_id
                    WHERE {where_sql}
                    ORDER BY ev.created_at DESC, ev.rowid DESC
                    LIMIT ?""",
                params,
            ).fetchall()
            return [self._hydrate_event_row(dict(r)) for r in rows]

    def get_event(self, workspace_id: str, event_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """SELECT ev.*, ep.name AS endpoint_name, ep.provider AS endpoint_provider,
                          ep.source_token AS endpoint_token, ep.target_url AS endpoint_target_url,
                          ep.max_retries AS endpoint_max_retries
                   FROM events ev
                   JOIN endpoints ep ON ep.id = ev.endpoint_id
                   WHERE ev.workspace_id = ? AND ev.id = ?""",
                (workspace_id, event_id),
            ).fetchone()
            if not row:
                return None
            return self._hydrate_event_row(dict(row))

    def get_event_internal(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Internal lookup for background delivery worker."""
        with self._lock:
            row = self._conn.execute(
                """SELECT ev.*, ep.name AS endpoint_name, ep.provider AS endpoint_provider,
                          ep.source_token AS endpoint_token, ep.target_url AS endpoint_target_url,
                          ep.max_retries AS endpoint_max_retries
                   FROM events ev
                   JOIN endpoints ep ON ep.id = ev.endpoint_id
                   WHERE ev.id = ?""",
                (event_id,),
            ).fetchone()
            if not row:
                return None
            return self._hydrate_event_row(dict(row))

    def record_delivery(
        self,
        event_id: str,
        workspace_id: str,
        attempt_number: int,
        target_url: str,
        delivery_status: str,
        http_status: Optional[int],
        response_headers: Dict[str, str],
        response_body: str,
        error_message: str,
        duration_ms: int,
        new_event_status: str,
        next_retry_at: Optional[int],
    ) -> Dict[str, Any]:
        now = int(time.time())
        del_id = _new_id("del")
        with self._lock:
            self._conn.execute(
                """INSERT INTO deliveries
                (id, event_id, workspace_id, attempt_number, target_url, status, http_status,
                 response_headers_json, response_body, error_message, duration_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    del_id,
                    event_id,
                    workspace_id,
                    attempt_number,
                    target_url,
                    delivery_status,
                    http_status,
                    json.dumps(response_headers),
                    response_body[:16384],
                    error_message[:1024],
                    duration_ms,
                    now,
                ),
            )
            self._conn.execute(
                """UPDATE events
                   SET status = ?, attempt_count = ?, next_retry_at = ?,
                       last_http_status = ?, last_duration_ms = ?, updated_at = ?
                   WHERE id = ? AND workspace_id = ?""",
                (
                    new_event_status,
                    attempt_number,
                    next_retry_at,
                    http_status,
                    duration_ms,
                    now,
                    event_id,
                    workspace_id,
                ),
            )
            self._conn.commit()
        return {
            "id": del_id,
            "event_id": event_id,
            "attempt_number": attempt_number,
            "target_url": target_url,
            "status": delivery_status,
            "http_status": http_status,
            "response_headers": response_headers,
            "response_body": response_body[:16384],
            "error_message": error_message[:1024],
            "duration_ms": duration_ms,
            "created_at": now,
        }

    def list_deliveries(self, workspace_id: str, event_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM deliveries
                   WHERE workspace_id = ? AND event_id = ?
                   ORDER BY attempt_number ASC, created_at ASC""",
                (workspace_id, event_id),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["response_headers"] = json.loads(d.pop("response_headers_json", "{}"))
                except Exception:
                    d["response_headers"] = {}
                out.append(d)
            return out

    def get_due_retry_event_ids(self, now: Optional[int] = None, limit: int = 20) -> List[str]:
        ts = int(now if now is not None else time.time())
        with self._lock:
            rows = self._conn.execute(
                """SELECT id FROM events
                   WHERE status = 'retrying' AND next_retry_at IS NOT NULL AND next_retry_at <= ?
                   ORDER BY next_retry_at ASC
                   LIMIT ?""",
                (ts, limit),
            ).fetchall()
            return [str(r["id"]) for r in rows]

    def list_dlq_event_ids(self, workspace_id: str, endpoint_id: Optional[str] = None) -> List[str]:
        with self._lock:
            if endpoint_id:
                rows = self._conn.execute(
                    "SELECT id FROM events WHERE workspace_id = ? AND endpoint_id = ? AND status = 'dlq' ORDER BY created_at ASC",
                    (workspace_id, endpoint_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id FROM events WHERE workspace_id = ? AND status = 'dlq' ORDER BY created_at ASC",
                    (workspace_id,),
                ).fetchall()
            return [str(r["id"]) for r in rows]

    def get_workspace_stats(self, workspace_id: str) -> Dict[str, Any]:
        with self._lock:
            ep_count = self._conn.execute(
                "SELECT COUNT(*) FROM endpoints WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
            row = self._conn.execute(
                """SELECT
                     COUNT(*) AS total_events,
                     SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END) AS delivered_count,
                     SUM(CASE WHEN status = 'retrying' THEN 1 ELSE 0 END) AS retrying_count,
                     SUM(CASE WHEN status = 'dlq' THEN 1 ELSE 0 END) AS dlq_count,
                     SUM(CASE WHEN status = 'received' THEN 1 ELSE 0 END) AS received_count,
                     SUM(CASE WHEN signature_status = 'verified' THEN 1 ELSE 0 END) AS verified_count,
                     SUM(CASE WHEN signature_status IN ('invalid', 'missing') THEN 1 ELSE 0 END) AS failed_sig_count,
                     AVG(CASE WHEN last_duration_ms IS NOT NULL THEN last_duration_ms END) AS avg_latency_ms
                   FROM events
                   WHERE workspace_id = ?""",
                (workspace_id,),
            ).fetchone()
            total = int(row["total_events"] or 0)
            delivered = int(row["delivered_count"] or 0)
            retrying = int(row["retrying_count"] or 0)
            dlq = int(row["dlq_count"] or 0)
            received = int(row["received_count"] or 0)
            verified = int(row["verified_count"] or 0)
            failed_sig = int(row["failed_sig_count"] or 0)
            avg_ms = round(float(row["avg_latency_ms"]), 1) if row["avg_latency_ms"] is not None else 0.0
            return {
                "endpoint_count": int(ep_count),
                "total_events": total,
                "delivered_count": delivered,
                "retrying_count": retrying,
                "dlq_count": dlq,
                "received_count": received,
                "verified_count": verified,
                "failed_sig_count": failed_sig,
                "verified_rate": round((verified / total) * 100, 1) if total > 0 else 100.0,
                "delivery_rate": round((delivered / max(1, delivered + dlq + retrying)) * 100, 1)
                if (delivered + dlq + retrying) > 0
                else 100.0,
                "avg_latency_ms": avg_ms,
            }

    @staticmethod
    def _hydrate_event_row(row: Dict[str, Any]) -> Dict[str, Any]:
        try:
            row["headers"] = json.loads(row.pop("headers_json", "{}"))
        except Exception:
            row["headers"] = {}
        return row
