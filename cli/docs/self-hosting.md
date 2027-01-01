# Self-Hosting

`wait-for-git` supports two self-hosting architectures so operators can choose between 1-click onboarding and full sovereign isolation.

Canonical online documentation: https://waitforgit.dev/docs/self-hosting/

## Mode 1: Official App Relay

```sh
wfg setup --self-hosted --gateway-url https://wfg.example.com
```

The official `wait-for-git` GitHub App verifies incoming GitHub webhook signatures and statelessly forwards signed payloads to your domain-verified Gateway up to the plan's monthly delivery allowance. No private GitHub App creation is required.

## Mode 2: Sovereign App (2-Click GitHub App Manifest)

```sh
wfg setup --self-hosted --own-app --gateway-url https://api.example.com --print-manifest
wfg setup --self-hosted --own-app --gateway-url https://api.example.com
```

Uses GitHub's App Manifest flow so GitHub creates your own private GitHub App delivering webhooks directly to your Gateway (`/webhooks/github`) with zero third-party relay in the path. Pass `--print-manifest` to output the 9 read-only permission, 14 zero-code event manifest JSON (`hook_attributes.url` and `redirect_url` bound to your Gateway origin; `contents` and `release` are omitted by default, and self-hosted operators needing `wfg release` can opt into `Contents: Read-only` + `Release` post-creation).

## Gateway HTTP Endpoints

All self-hosted Gateways expose the canonical route table enforced by the Cloudflare Zone WAF allowlist:

- `GET /healthz` — health probe
- `POST /webhooks/github` — GitHub webhook ingestion (HMAC verified)
- `GET /v1/auth/github/callback` — GitHub App / OAuth callback
- `POST /v1/auth/exchange` — one-time `ghu_` to `wfg_` Machine Key exchange
- `GET /v1/connect` — authenticated Hibernatable WebSocket endpoint
- `GET /v1/state` — current repository/target reconciliation snapshot
- `GET|POST|DELETE /v1/keys` — Machine Key management
- `POST /v1/relay/verify` — Official App Relay domain verification
- `GET|POST|DELETE /v1/waits` — Detached Wait registration, listing, and cancellation
- `GET|POST /v1/inbox` — Pull Inbox listing, fenced lease claim, and idempotent ack
- `GET|POST|DELETE /v1/destinations` — Wakeup Destination challenge, verification, listing, and removal

Configure optional Detached Wait and wakeup limits with `WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER`, `WFG_INBOX_RETENTION_HOURS`, `WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY`, and `WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY`. Each verified Wakeup Destination receives its own generated 64-character hex HMAC-SHA256 signing secret returned once upon verification.

Always keep `workers_dev` and `preview_urls` disabled (`false`) so traffic enters exclusively through the WAF-protected route allowlist.
