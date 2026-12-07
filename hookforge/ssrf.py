"""SSRF-safe outbound URL validator blocking loopback, private, link-local, and metadata IPs."""

from __future__ import annotations

import ipaddress
import socket
import urllib.request
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
CLOUD_METADATA_NETWORK = ipaddress.ip_network("169.254.0.0/16")


@dataclass(frozen=True)
class SSRFCheckResult:
    allowed: bool
    reason: str
    resolved_ips: Tuple[str, ...] = ()


def _is_ip_blocked(ip_str: str) -> Tuple[bool, str]:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True, f"Loopback address blocked ({addr})"
    if addr.is_private:
        return True, f"Private network address blocked ({addr})"
    if addr.is_link_local:
        return True, f"Link-local / cloud metadata address blocked ({addr})"
    if addr.is_multicast:
        return True, f"Multicast address blocked ({addr})"
    if addr.is_reserved:
        return True, f"Reserved address blocked ({addr})"
    if addr.is_unspecified:
        return True, f"Unspecified address blocked ({addr})"
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in CGNAT_NETWORK:
            return True, f"Carrier-grade NAT address blocked ({addr})"
        if addr in CLOUD_METADATA_NETWORK:
            return True, f"Cloud metadata address blocked ({addr})"
    if not addr.is_global:
        return True, f"Non-global address blocked ({addr})"
    return False, "ok"


def validate_target_url(
    url: str,
    resolver: Optional[Callable[[str, int], List[str]]] = None,
) -> SSRFCheckResult:
    """Validate an outbound webhook forwarding target URL against SSRF attacks."""
    if not url or not isinstance(url, str):
        return SSRFCheckResult(False, "Target URL is empty.")

    url = url.strip()
    try:
        parsed = urlparse(url)
    except Exception:
        return SSRFCheckResult(False, "Malformed target URL.")

    if parsed.scheme not in ("http", "https"):
        return SSRFCheckResult(False, f"Scheme '{parsed.scheme}' is not allowed (only http/https).")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return SSRFCheckResult(False, "Target URL must include a valid hostname.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        return SSRFCheckResult(False, f"Hostname '{hostname}' is blocked by SSRF policy.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port < 1 or port > 65535:
        return SSRFCheckResult(False, f"Invalid port {port}.")

    # Check if hostname is already a literal IP
    try:
        literal_ip = ipaddress.ip_address(hostname)
        blocked, reason = _is_ip_blocked(str(literal_ip))
        if blocked:
            return SSRFCheckResult(False, reason)
        return SSRFCheckResult(True, "ok", (str(literal_ip),))
    except ValueError:
        pass

    # Resolve DNS and inspect every returned IP
    try:
        if resolver is not None:
            ips = list(dict.fromkeys(resolver(hostname, port)))
        else:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            ips = list(dict.fromkeys(info[4][0] for info in infos if info[4]))
    except socket.gaierror as exc:
        return SSRFCheckResult(False, f"DNS resolution failed for '{hostname}': {exc}")
    except Exception as exc:
        return SSRFCheckResult(False, f"Failed to resolve '{hostname}': {exc}")

    if not ips:
        return SSRFCheckResult(False, f"No DNS records found for '{hostname}'.")

    for ip_str in ips:
        blocked, reason = _is_ip_blocked(ip_str)
        if blocked:
            return SSRFCheckResult(False, f"Resolved IP for '{hostname}' rejected: {reason}", tuple(ips))

    return SSRFCheckResult(True, "ok", tuple(ips))


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic HTTP redirects to prevent SSRF redirect bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
