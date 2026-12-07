"""Unit tests for HMAC webhook signature verification and generation."""

from __future__ import annotations

import base64
import secrets
import time
import unittest

from hookforge.signatures import generate_signature_headers, verify_signature


class TestSignatures(unittest.TestCase):
    def setUp(self) -> None:
        self.body = b'{"id":"evt_123","type":"invoice.payment_succeeded","amount":4900}'
        self.now = int(time.time())

    def test_stripe_valid_and_tampered(self) -> None:
        secret = "whsec_test_stripe_secret"
        headers = generate_signature_headers("stripe", secret, self.body, now=self.now)
        res = verify_signature("stripe", secret, headers, self.body, now=self.now)
        self.assertEqual(res.status, "verified")

        tampered = generate_signature_headers("stripe", secret, self.body, now=self.now, tamper=True)
        res_bad = verify_signature("stripe", secret, tampered, self.body, now=self.now)
        self.assertEqual(res_bad.status, "invalid")

    def test_stripe_expired_timestamp(self) -> None:
        secret = "whsec_test_stripe_secret"
        old_ts = self.now - 900
        headers = generate_signature_headers("stripe", secret, self.body, now=old_ts)
        res = verify_signature("stripe", secret, headers, self.body, tolerance_seconds=300, now=self.now)
        self.assertEqual(res.status, "invalid")
        self.assertIn("tolerance", res.detail)

    def test_github_valid_missing_and_tampered(self) -> None:
        secret = "gh_secret_12345"
        headers = generate_signature_headers("github", secret, self.body)
        self.assertEqual(verify_signature("github", secret, headers, self.body).status, "verified")
        self.assertEqual(verify_signature("github", secret, {}, self.body).status, "missing")
        bad = generate_signature_headers("github", secret, self.body, tamper=True)
        self.assertEqual(verify_signature("github", secret, bad, self.body).status, "invalid")

    def test_shopify_valid_and_tampered(self) -> None:
        secret = "shopify_shared_secret"
        headers = generate_signature_headers("shopify", secret, self.body)
        self.assertEqual(verify_signature("shopify", secret, headers, self.body).status, "verified")
        bad = generate_signature_headers("shopify", secret, self.body, tamper=True)
        self.assertEqual(verify_signature("shopify", secret, bad, self.body).status, "invalid")

    def test_standard_webhooks_polar_valid_and_tampered(self) -> None:
        raw_key = secrets.token_bytes(24)
        secret = "whsec_" + base64.b64encode(raw_key).decode("ascii")
        headers = generate_signature_headers("standard", secret, self.body, now=self.now)
        res = verify_signature("standard", secret, headers, self.body, now=self.now)
        self.assertEqual(res.status, "verified")

        bad = generate_signature_headers("standard", secret, self.body, now=self.now, tamper=True)
        res_bad = verify_signature("standard", secret, bad, self.body, now=self.now)
        self.assertEqual(res_bad.status, "invalid")

    def test_custom_and_unconfigured(self) -> None:
        secret = "custom_hmac_key"
        headers = generate_signature_headers("custom", secret, self.body)
        self.assertEqual(verify_signature("custom", secret, headers, self.body).status, "verified")
        self.assertEqual(verify_signature("none", "", {}, self.body).status, "unconfigured")


if __name__ == "__main__":
    unittest.main()
