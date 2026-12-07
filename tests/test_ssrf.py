"""Unit tests for SSRF-safe outbound target URL validation."""

from __future__ import annotations

import unittest

from hookforge.ssrf import validate_target_url


class TestSSRFGuard(unittest.TestCase):
    def test_blocks_loopback_and_localhost(self) -> None:
        for url in [
            "http://127.0.0.1/hook",
            "http://127.0.0.1:8794/in/wh_abc",
            "http://localhost/hook",
            "http://[::1]/hook",
            "http://[::ffff:127.0.0.1]/hook",
        ]:
            res = validate_target_url(url)
            self.assertFalse(res.allowed, f"Expected SSRF block for {url}")

    def test_blocks_private_and_cloud_metadata_ips(self) -> None:
        for url in [
            "http://10.0.0.5/internal",
            "http://172.16.0.10/internal",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://100.64.0.1/cgnat",
            "http://service.internal/webhook",
        ]:
            res = validate_target_url(url)
            self.assertFalse(res.allowed, f"Expected SSRF block for {url}")

    def test_blocks_non_http_schemes(self) -> None:
        for url in ["file:///etc/passwd", "ftp://example.com/file", "gopher://127.0.0.1:6379/"]:
            res = validate_target_url(url)
            self.assertFalse(res.allowed, f"Expected scheme block for {url}")

    def test_blocks_dns_resolving_to_private_ip(self) -> None:
        res = validate_target_url(
            "https://evil-rebind.example.com/hook",
            resolver=lambda host, port: ["10.1.2.3"],
        )
        self.assertFalse(res.allowed)
        self.assertIn("Private", res.reason)

    def test_allows_public_routable_ip(self) -> None:
        res = validate_target_url(
            "https://hooks.acme-saas.example/v1/stripe",
            resolver=lambda host, port: ["93.184.216.34"],
        )
        self.assertTrue(res.allowed)
        self.assertEqual(res.resolved_ips, ("93.184.216.34",))


if __name__ == "__main__":
    unittest.main()
