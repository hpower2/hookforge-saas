"""End-to-end integration tests for HookForge HTTP API, auth, isolation, ingestion, DLQ replay & SSE."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, Optional, Tuple

from hookforge.auth import hash_password, verify_password
from hookforge.config import Config
from hookforge.server import create_server
from hookforge.signatures import generate_signature_headers
from hookforge.ssrf import SSRFCheckResult, validate_target_url


class TestHookForgeE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_hookforge.db")
        self.upstream_responses = [(200, {"X-Upstream": "ok"}, '{"received":true}')]
        self.upstream_calls: list[Dict[str, Any]] = []

        def fake_sender(url: str, body: bytes, headers: Dict[str, str], timeout: float):
            self.upstream_calls.append({"url": url, "body": body, "headers": headers})
            if len(self.upstream_responses) > 1:
                return self.upstream_responses.pop(0)
            return self.upstream_responses[0]

        def test_ssrf_validator(url: str) -> SSRFCheckResult:
            # Real SSRF checks still run; only mock DNS for our synthetic public test domain
            if "hooks.customer.test" in url:
                return SSRFCheckResult(True, "ok", ("93.184.216.34",))
            return validate_target_url(url)

        self.cfg = Config(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            public_url="https://hookforge.iafri.com",
            allow_insecure_cookies=True,
            retry_poll_interval=0.2,
        )
        self.server = create_server(
            self.cfg,
            ssrf_validator=test_ssrf_validator,
            http_sender=fake_sender,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.app.close()
        self.server.server_close()
        self.tmp_dir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        cookie: Optional[str] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = dict(headers or {})
        if cookie:
            req_headers["Cookie"] = cookie
        raw_body: Optional[bytes] = None
        if isinstance(body, (dict, list)):
            raw_body = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            raw_body = body.encode("utf-8")
        elif isinstance(body, bytes):
            raw_body = body
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_headers, data

    def _register_and_get_cookie(self, email: str, name: str, password: str = "StrongPass123!") -> str:
        status, headers, _ = self._req(
            "POST",
            "/api/auth/register",
            {"email": email, "name": name, "password": password, "workspace_name": f"{name} WS"},
        )
        self.assertEqual(status, 201)
        set_cookie = headers.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("hookforge_session=", set_cookie)
        return set_cookie.split(";", 1)[0]

    def test_pbkdf2_password_hashing_and_wal_mode(self) -> None:
        h = hash_password("SecretPass99!")
        self.assertTrue(h.startswith("pbkdf2_sha256$200000$"))
        self.assertTrue(verify_password("SecretPass99!", h))
        self.assertFalse(verify_password("WrongPass", h))
        self.assertEqual(self.server.app.db.journal_mode(), "wal")

    def test_public_pages_health_and_demo_simulator(self) -> None:
        for path in ("/", "/app", "/health", "/api/config", "/static/styles.css"):
            status, _, data = self._req("GET", path)
            self.assertEqual(status, 200, f"GET {path} failed")
            self.assertGreater(len(data), 10)

        status, _, data = self._req(
            "POST", "/api/demo/simulate", {"provider": "stripe", "tamper": False, "simulate_retry": True}
        )
        self.assertEqual(status, 200)
        sim = json.loads(data)
        self.assertEqual(sim["signature_status"], "verified")
        self.assertEqual(len(sim["waterfall"]), 2)

        status, _, data = self._req("POST", "/api/demo/simulate", {"provider": "github", "tamper": True})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["signature_status"], "invalid")

    def test_auth_and_multi_tenant_workspace_isolation(self) -> None:
        cookie_a = self._register_and_get_cookie("alice@acme.io", "Alice")
        cookie_b = self._register_and_get_cookie("bob@beta.io", "Bob")

        # Alice creates an endpoint
        st, _, body = self._req(
            "POST",
            "/api/endpoints",
            {"name": "Alice Stripe", "provider": "stripe", "target_url": "https://hooks.customer.test/alice"},
            cookie=cookie_a,
        )
        self.assertEqual(st, 201)
        ep_a = json.loads(body)["endpoint"]

        # Bob cannot see Alice's endpoint
        st, _, body = self._req("GET", "/api/endpoints", cookie=cookie_b)
        self.assertEqual(st, 200)
        bob_ep_ids = [e["id"] for e in json.loads(body)["endpoints"]]
        self.assertNotIn(ep_a["id"], bob_ep_ids)

        # Bob cannot delete or update Alice's endpoint
        st, _, _ = self._req("DELETE", f"/api/endpoints/{ep_a['id']}", cookie=cookie_b)
        self.assertEqual(st, 404)

        # Fire test event on Alice's endpoint; Bob cannot inspect or replay it
        st, _, body = self._req("POST", f"/api/endpoints/{ep_a['id']}/test", {}, cookie=cookie_a)
        self.assertEqual(st, 201)
        ev_a = json.loads(body)["event"]

        st, _, _ = self._req("GET", f"/api/events/{ev_a['id']}", cookie=cookie_b)
        self.assertEqual(st, 404)
        st, _, _ = self._req("POST", f"/api/events/{ev_a['id']}/replay", {}, cookie=cookie_b)
        self.assertEqual(st, 404)

    def test_ssrf_blocked_on_endpoint_creation(self) -> None:
        cookie = self._register_and_get_cookie("sec@acme.io", "Sec")
        for bad_url in [
            "http://127.0.0.1:8794/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.10/hook",
            "http://localhost/internal",
        ]:
            st, _, body = self._req(
                "POST",
                "/api/endpoints",
                {"name": "Evil", "provider": "stripe", "target_url": bad_url},
                cookie=cookie,
            )
            self.assertEqual(st, 400, f"Expected 400 SSRF block for {bad_url}")
            self.assertIn("SSRF", json.loads(body)["error"])

    def test_live_ingest_forwarding_dlq_and_replay(self) -> None:
        cookie = self._register_and_get_cookie("ops@acme.io", "Ops")
        st, _, body = self._req(
            "POST",
            "/api/endpoints",
            {
                "name": "GitHub Prod",
                "provider": "github",
                "signing_secret": "gh_prod_secret",
                "target_url": "https://hooks.customer.test/github",
                "max_retries": 0,  # fail immediately to DLQ on 500
            },
            cookie=cookie,
        )
        self.assertEqual(st, 201)
        ep = json.loads(body)["endpoint"]

        # Configure upstream to return 500 first, then 200 on replay
        self.upstream_responses = [
            (500, {}, "Internal Server Error"),
            (200, {"X-Ack": "1"}, '{"ok":true}'),
        ]

        payload = b'{"ref":"refs/heads/main","commits":1}'
        sig_headers = generate_signature_headers("github", "gh_prod_secret", payload)
        sig_headers["Content-Type"] = "application/json"

        st, _, body = self._req("POST", f"/in/{ep['source_token']}", payload, headers=sig_headers)
        self.assertEqual(st, 202)
        ingest_resp = json.loads(body)
        self.assertEqual(ingest_resp["signature_status"], "verified")
        ev_id = ingest_resp["event_id"]

        # Wait briefly for async forwarding thread to record DLQ attempt
        deadline = time.time() + 3.0
        detail = None
        while time.time() < deadline:
            st, _, dbody = self._req("GET", f"/api/events/{ev_id}", cookie=cookie)
            detail = json.loads(dbody)
            if detail["event"]["status"] == "dlq":
                break
            time.sleep(0.05)

        self.assertIsNotNone(detail)
        self.assertEqual(detail["event"]["status"], "dlq")
        self.assertEqual(len(detail["deliveries"]), 1)
        self.assertEqual(detail["deliveries"][0]["http_status"], 500)
        self.assertIn("curl -X POST", detail["curl"])

        # Bulk DLQ Replay should succeed with 200
        st, _, rbody = self._req("POST", "/api/dlq/replay", {}, cookie=cookie)
        self.assertEqual(st, 200)
        replay_res = json.loads(rbody)
        self.assertEqual(replay_res["replayed"], 1)
        self.assertEqual(replay_res["succeeded"], 1)

        st, _, dbody = self._req("GET", f"/api/events/{ev_id}", cookie=cookie)
        detail_after = json.loads(dbody)
        self.assertEqual(detail_after["event"]["status"], "delivered")
        self.assertEqual(len(detail_after["deliveries"]), 2)
        self.assertEqual(detail_after["deliveries"][1]["http_status"], 200)

    def test_sse_stream_delivers_live_events(self) -> None:
        cookie = self._register_and_get_cookie("sse@acme.io", "StreamUser")
        st, _, body = self._req("GET", "/api/endpoints", cookie=cookie)
        ep = json.loads(body)["endpoints"][0]

        received_lines: list[str] = []
        connected_evt = threading.Event()

        def read_sse():
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=4)
            conn.request("GET", "/api/stream", headers={"Cookie": cookie})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            while len(received_lines) < 6:
                line = resp.fp.readline().decode("utf-8", errors="replace")
                if not line:
                    break
                received_lines.append(line.strip())
                if "event: connected" in line:
                    connected_evt.set()
                if "event: event" in line:
                    # read data line too
                    data_line = resp.fp.readline().decode("utf-8", errors="replace").strip()
                    received_lines.append(data_line)
                    break
            conn.close()

        t = threading.Thread(target=read_sse, daemon=True)
        t.start()
        self.assertTrue(connected_evt.wait(timeout=3.0), "SSE stream did not connect")

        # Fire a test webhook and verify it arrives on the SSE stream
        st, _, _ = self._req("POST", f"/api/endpoints/{ep['id']}/test", {}, cookie=cookie)
        self.assertEqual(st, 201)
        t.join(timeout=3.0)

        joined = "\n".join(received_lines)
        self.assertIn("event: connected", joined)
        self.assertIn("event: event", joined)


if __name__ == "__main__":
    unittest.main()
