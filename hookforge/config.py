"""Environment-driven configuration for HookForge (zero hardcoded secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8794
    db_path: str = "hookforge.db"
    public_url: str = "https://hookforge.iafri.com"
    polar_org_id: str = "5211fb23-3163-4838-8d71-3ec64a02b563"
    polar_pro_checkout_url: str = "https://buy.polar.sh/polar_cl_GDqkUo0JxtjC8tMlVen6yXmZBGgek4DIT33Mn14jZld"
    polar_team_checkout_url: str = "https://buy.polar.sh/polar_cl_9A57xugJEUdgKLstQYCNMNvYf56DRGDURX7l0116RbK"
    session_ttl_seconds: int = 60 * 60 * 24 * 14  # 14 days
    max_body_bytes: int = 2 * 1024 * 1024  # 2 MB
    delivery_timeout_seconds: float = 8.0
    retry_poll_interval: float = 1.0
    allow_insecure_cookies: bool = False

    @classmethod
    def from_env(cls) -> "Config":
        public_url = os.environ.get("HOOKFORGE_PUBLIC_URL", "https://hookforge.iafri.com").rstrip("/")
        polar_org_id = os.environ.get("POLAR_ORGANIZATION_ID", "5211fb23-3163-4838-8d71-3ec64a02b563")
        return cls(
            host=os.environ.get("HOOKFORGE_HOST", "127.0.0.1"),
            port=int(os.environ.get("HOOKFORGE_PORT", "8794")),
            db_path=os.environ.get("HOOKFORGE_DB", "hookforge.db"),
            public_url=public_url,
            polar_org_id=polar_org_id,
            polar_pro_checkout_url=os.environ.get(
                "POLAR_PRO_CHECKOUT_URL",
                "https://buy.polar.sh/polar_cl_GDqkUo0JxtjC8tMlVen6yXmZBGgek4DIT33Mn14jZld",
            ),
            polar_team_checkout_url=os.environ.get(
                "POLAR_TEAM_CHECKOUT_URL",
                "https://buy.polar.sh/polar_cl_9A57xugJEUdgKLstQYCNMNvYf56DRGDURX7l0116RbK",
            ),
            session_ttl_seconds=int(os.environ.get("HOOKFORGE_SESSION_TTL", str(60 * 60 * 24 * 14))),
            max_body_bytes=int(os.environ.get("HOOKFORGE_MAX_BODY_BYTES", str(2 * 1024 * 1024))),
            delivery_timeout_seconds=float(os.environ.get("HOOKFORGE_DELIVERY_TIMEOUT", "8.0")),
            retry_poll_interval=float(os.environ.get("HOOKFORGE_RETRY_POLL_INTERVAL", "1.0")),
            allow_insecure_cookies=os.environ.get("HOOKFORGE_ALLOW_INSECURE_COOKIES", "false").lower()
            in ("1", "true", "yes"),
        )
