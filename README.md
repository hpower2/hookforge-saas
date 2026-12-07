# HookForge

Production-grade B2B SaaS for **Webhook Ingestion, HMAC Signature Verification, SSRF-Safe Forwarding, Automatic Retries, and 1-Click Dead-Letter Queue (DLQ) Replay**.

## Features

- **Multi-Tenant Authentication**: `PBKDF2-HMAC-SHA256` (200k iterations) + `HttpOnly` sessions + durable SQLite WAL (`hookforge.db`).
- **Live Webhook Ingestion (`POST /in/<source_token>`)**: Generates unique production webhook URLs (`https://hookforge.iafri.com/in/wh_...`), captures full headers, raw payload, source IP, and timestamp.
- **Cryptographic HMAC Verification**: Constant-time verification for **Stripe**, **GitHub (`X-Hub-Signature-256`)**, **Shopify**, **Standard Webhooks / Polar**, and **Custom HMAC-SHA256**.
- **SSRF-Safe Forwarding, Retries & DLQ**: DNS-resolving SSRF guard blocking loopback, RFC1918 private networks, link-local / cloud metadata IPs, and redirect bypasses; exponential backoff retry queue; Dead-Letter Queue with **1-Click Replay**, **Bulk DLQ Replay**, and **Copy as cURL**.
- **Real-Time SSE Inspector (`GET /api/stream`)**: 3-pane obsidian workspace console (`/app`) and interactive landing page simulator (`/`).

## Quickstart

```bash
python3 -u run.py
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `HOOKFORGE_HOST` | `127.0.0.1` | Bind host |
| `HOOKFORGE_PORT` | `8794` | Bind port |
| `HOOKFORGE_DB` | `hookforge.db` | SQLite WAL database path |
| `HOOKFORGE_PUBLIC_URL` | `https://hookforge.iafri.com` | Public base URL for ingest URLs & cURL |
| `POLAR_ORGANIZATION_ID` | `5211fb23-3163-4838-8d71-3ec64a02b563` | Polar.sh Organization ID |
| `POLAR_PRO_CHECKOUT_URL` | *(live Pro $19/mo checkout)* | Polar.sh Pro checkout link |
| `POLAR_TEAM_CHECKOUT_URL` | *(live Team $49/mo checkout)* | Polar.sh Team checkout link |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
