#!/usr/bin/env python3
"""HookForge production entry point."""

from __future__ import annotations

import signal
import sys
import time

from hookforge import __version__
from hookforge.config import Config
from hookforge.server import create_server


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main() -> int:
    cfg = Config.from_env()
    server = create_server(cfg)
    server.app.start_background_workers()

    def _shutdown(signum, _frame):
        _log(f"Received signal {signum}, shutting down HookForge...")
        server.app.close()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    _log(
        f"HookForge v{__version__} listening on http://{cfg.host}:{cfg.port} "
        f"(public={cfg.public_url}, db={cfg.db_path}, wal={server.app.db.journal_mode()})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.app.close()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
