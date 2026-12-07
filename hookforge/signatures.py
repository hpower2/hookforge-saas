"""HMAC webhook signature verification and generation for major B2B providers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

SUPPORTED_PROVIDERS = ("stripe", "github", "shopify", "standard", "custom", "none")


@dataclass(frozen=True)
class SignatureResult:
    status: str  # verified | invalid | missing | unconfigured
    detail: str
    header_used: Optional[str] = None


def _get_header_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def verify_signature(
    provider: str,
    secret: str,
    headers: Mapping[str, str],
    raw_body: bytes,
    tolerance_seconds: int = 300,
    now: Optional[int] = None,
) -> SignatureResult:
    """Verify incoming webhook HMAC signature for the configured provider."""
    provider = (provider or "none").lower().strip()
    if provider == "none" or not secret:
        return SignatureResult("unconfigured", "No signing secret configured for this endpoint.")

    current_ts = int(now if now is not None else time.time())

    if provider == "stripe":
        sig_header = _get_header_ci(headers, "Stripe-Signature")
        if not sig_header:
            return SignatureResult("missing", "Missing Stripe-Signature header.", "Stripe-Signature")
        timestamp = None
        v1_sigs: list[str] = []
        for part in sig_header.split(","):
            part = part.strip()
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k == "t":
                timestamp = v
            elif k == "v1":
                v1_sigs.append(v)
        if not timestamp or not v1_sigs:
            return SignatureResult(
                "invalid", "Malformed Stripe-Signature header (missing t or v1).", "Stripe-Signature"
            )
        try:
            ts_int = int(timestamp)
        except ValueError:
            return SignatureResult("invalid", "Invalid timestamp in Stripe-Signature.", "Stripe-Signature")
        if tolerance_seconds > 0 and abs(current_ts - ts_int) > tolerance_seconds:
            return SignatureResult(
                "invalid",
                f"Stripe timestamp outside tolerance ({abs(current_ts - ts_int)}s > {tolerance_seconds}s).",
                "Stripe-Signature",
            )
        signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, cand) for cand in v1_sigs):
            return SignatureResult("verified", "Stripe HMAC-SHA256 (v1) signature verified.", "Stripe-Signature")
        return SignatureResult("invalid", "Stripe HMAC-SHA256 digest mismatch.", "Stripe-Signature")

    if provider == "github":
        sig_header = _get_header_ci(headers, "X-Hub-Signature-256")
        if not sig_header:
            return SignatureResult("missing", "Missing X-Hub-Signature-256 header.", "X-Hub-Signature-256")
        if not sig_header.startswith("sha256="):
            return SignatureResult(
                "invalid", "X-Hub-Signature-256 must start with 'sha256='.", "X-Hub-Signature-256"
            )
        provided = sig_header[len("sha256=") :].strip()
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, provided):
            return SignatureResult("verified", "GitHub X-Hub-Signature-256 verified.", "X-Hub-Signature-256")
        return SignatureResult("invalid", "GitHub HMAC-SHA256 digest mismatch.", "X-Hub-Signature-256")

    if provider == "shopify":
        sig_header = _get_header_ci(headers, "X-Shopify-Hmac-Sha256")
        if not sig_header:
            return SignatureResult(
                "missing", "Missing X-Shopify-Hmac-Sha256 header.", "X-Shopify-Hmac-Sha256"
            )
        digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
        expected = base64.b64encode(digest).decode("ascii")
        if hmac.compare_digest(expected, sig_header.strip()):
            return SignatureResult(
                "verified", "Shopify Base64 HMAC-SHA256 verified.", "X-Shopify-Hmac-Sha256"
            )
        return SignatureResult("invalid", "Shopify HMAC-SHA256 digest mismatch.", "X-Shopify-Hmac-Sha256")

    if provider == "standard":
        wh_id = _get_header_ci(headers, "webhook-id")
        wh_ts = _get_header_ci(headers, "webhook-timestamp")
        wh_sig = _get_header_ci(headers, "webhook-signature")
        if not wh_id or not wh_ts or not wh_sig:
            return SignatureResult(
                "missing",
                "Missing Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature).",
                "webhook-signature",
            )
        try:
            ts_int = int(wh_ts)
        except ValueError:
            return SignatureResult("invalid", "Invalid webhook-timestamp value.", "webhook-signature")
        if tolerance_seconds > 0 and abs(current_ts - ts_int) > tolerance_seconds:
            return SignatureResult(
                "invalid",
                f"Standard Webhooks timestamp outside tolerance ({abs(current_ts - ts_int)}s).",
                "webhook-signature",
            )
        key_bytes = _decode_standard_secret(secret)
        signed_payload = f"{wh_id}.{wh_ts}.".encode("utf-8") + raw_body
        expected = base64.b64encode(hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()).decode("ascii")
        candidates = []
        for token in wh_sig.split():
            if "," in token:
                ver, val = token.split(",", 1)
                if ver.strip() == "v1":
                    candidates.append(val.strip())
        if any(hmac.compare_digest(expected, cand) for cand in candidates):
            return SignatureResult(
                "verified", "Standard Webhooks / Polar HMAC-SHA256 (v1) verified.", "webhook-signature"
            )
        return SignatureResult("invalid", "Standard Webhooks signature mismatch.", "webhook-signature")

    if provider == "custom":
        sig_header = _get_header_ci(headers, "X-HookForge-Signature")
        header_name = "X-HookForge-Signature"
        if not sig_header:
            sig_header = _get_header_ci(headers, "X-Signature-256")
            header_name = "X-Signature-256"
        if not sig_header:
            return SignatureResult(
                "missing",
                "Missing X-HookForge-Signature or X-Signature-256 header.",
                "X-HookForge-Signature",
            )
        provided = sig_header.strip()
        if provided.startswith("sha256="):
            provided = provided[len("sha256=") :]
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, provided):
            return SignatureResult("verified", f"Custom HMAC-SHA256 ({header_name}) verified.", header_name)
        return SignatureResult("invalid", "Custom HMAC-SHA256 digest mismatch.", header_name)

    return SignatureResult("unconfigured", f"Unsupported provider '{provider}'.")


def _decode_standard_secret(secret: str) -> bytes:
    if secret.startswith("whsec_"):
        raw_b64 = secret[len("whsec_") :]
        try:
            return base64.b64decode(raw_b64)
        except Exception:
            return secret.encode("utf-8")
    return secret.encode("utf-8")


def generate_signature_headers(
    provider: str,
    secret: str,
    raw_body: bytes,
    now: Optional[int] = None,
    tamper: bool = False,
) -> Dict[str, str]:
    """Generate authentic (or intentionally tampered) signature headers for test events."""
    provider = (provider or "none").lower().strip()
    if provider == "none" or not secret:
        return {}

    ts = str(int(now if now is not None else time.time()))
    effective_secret = f"{secret}_tampered" if tamper else secret

    if provider == "stripe":
        signed = f"{ts}.".encode("utf-8") + raw_body
        digest = hmac.new(effective_secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
        return {"Stripe-Signature": f"t={ts},v1={digest}"}

    if provider == "github":
        digest = hmac.new(effective_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return {"X-Hub-Signature-256": f"sha256={digest}", "X-GitHub-Event": "push"}

    if provider == "shopify":
        digest = base64.b64encode(
            hmac.new(effective_secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
        ).decode("ascii")
        return {"X-Shopify-Hmac-Sha256": digest, "X-Shopify-Topic": "orders/paid"}

    if provider == "standard":
        wh_id = f"msg_{secrets.token_hex(8)}"
        key_bytes = _decode_standard_secret(effective_secret)
        signed = f"{wh_id}.{ts}.".encode("utf-8") + raw_body
        digest = base64.b64encode(hmac.new(key_bytes, signed, hashlib.sha256).digest()).decode("ascii")
        return {
            "webhook-id": wh_id,
            "webhook-timestamp": ts,
            "webhook-signature": f"v1,{digest}",
        }

    if provider == "custom":
        digest = hmac.new(effective_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return {"X-HookForge-Signature": f"sha256={digest}"}

    return {}
