# Self-Hosting

`wait-for-git` is designed to run cleanly on your own Cloudflare account with OpenTofu-managed infrastructure.

## Hosted vs Self-Hosted Modes

| Mode | Webhook Ingress | Setup Command | Data Boundary |
| --- | --- | --- | --- |
| Hosted (`waitforgit.dev`) | Managed Gateway and RepoHub | `wfg setup` | Operated by `waitforgit.dev` |
| Official App Relay | Official GitHub App verifies signatures and statelessly forwards signed payloads to your domain-verified Gateway | `wfg setup --self-hosted` | Event history lives in your own RepoHub SQLite Durable Object |
| Sovereign App | Your private GitHub App sends webhooks directly from GitHub to your Gateway | `wfg setup --self-hosted --own-app` | Zero-transit sovereign isolation |

## Official App Relay

With **Official App Relay**, you avoid registering and maintaining your own GitHub App. The official GitHub App verifies incoming GitHub webhook signatures and statelessly forwards the signed payload to your domain-verified self-hosted Gateway up to the configured monthly delivery allowance. Hostname validation blocks loopback, private, link-local, and metadata addresses to guard against SSRF.

```bash
wfg setup --self-hosted --gateway-url https://api.<domain>
```

Then verify your Gateway domain via `POST https://api.<domain>/v1/relay/verify`.

## 2-Click Sovereign App

Generate the manifest interactively in the [Console Manifest Generator](/console/#sovereign-manifest), or generate the minimal read-only GitHub App Manifest JSON from the CLI and run Sovereign App setup:

```bash
wfg setup --self-hosted --own-app --gateway-url https://api.<domain> --print-manifest
wfg setup --self-hosted --own-app --gateway-url https://api.<domain>
```

This uses GitHub's 2-click App Manifest flow to register a private **Sovereign App** (`public: false`) pointing its webhook URL directly to `https://<your-gateway>/webhooks/github` and its callback URL to `https://<your-gateway>/v1/auth/github/callback`. The generated manifest requests 9 zero-code read-only permissions and 14 webhook events, explicitly excluding `contents` access, all write permissions, and the `release` event. Self-hosted Sovereign App operators who need `wfg release` can explicitly opt into `Contents: Read-only` and the `Release` event in their private GitHub App settings after creation.

## Gateway Secrets and Environment Variables

Configure runtime secrets and variables on `wfg-gateway` (and `wfg-admin` for Access JWT verification):

| Variable | Default / Bound | Purpose |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET` | Secret (required) | HMAC-SHA256 webhook verification secret matching your GitHub App. |
| `GITHUB_CLIENT_ID` | `Iv23ligue05Cj4yzMH3I` | Optional GitHub App OAuth client ID for Web OAuth `/v1/auth/github/start` and `/v1/auth/github/callback`. |
| `GITHUB_CLIENT_SECRET` | Secret (optional) | Enables Web OAuth code exchange on `/v1/auth/github/callback`. When unset, `/v1/auth/github/start` fails closed with `503 web_oauth_not_configured` while CLI Device Flow continues working. |
| `CONSOLE_ORIGIN` | Optional HTTPS origin list | Authoritative comma-separated HTTPS origin allowlist for CORS and OAuth `return_origin`. Unset defaults strictly to `https://waitforgit.dev`; setting a custom value replaces it (include `https://waitforgit.dev` explicitly to allow both). Invalid entries fail closed (`503 web_oauth_misconfigured` on Web OAuth; CORS denied). First entry is the primary console link target. |
| `RELAY_SIGNING_SECRET` | Secret (relay) | HMAC secret used to sign Official App Relay forwarded webhook deliveries. |
| `RELAY_DEFAULT_MONTHLY_LIMIT` | `2,500` (clamped `<= 2,500`) | Optional owner-scoped monthly delivery limit across an owner's Official App Relay targets. |
| `WFG_GLOBAL_INGEST_PAUSED` | `"true"` to pause | Pauses webhook ingestion and `/v1/auth/exchange` (`503 service_paused` with `Retry-After: 300`). |
| `WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY` | `250,000` (clamped `<= 250,000`) | Optional global daily webhook budget. |
| `WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY` | `10,000` (clamped `<= 10,000`) | Optional per-owner daily webhook budget. |
| `WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY` | `1,000` (clamped `<= 1,000`) | Optional global daily `/v1/auth/exchange` budget. |
| `WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY` | `25,000` (clamped `<= 25,000`) | Optional global daily Official App Relay delivery budget. |
| `WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER` | `5` (clamped `1..1,000`) | Optional per-owner active Detached Wait cap (X3). |
| `WFG_INBOX_RETENTION_HOURS` | `24` (clamped `1..168`) | Optional Pull Inbox retention window in hours. |
| `WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY` | `100` (clamped `1..10,000`) | Optional per-owner daily Wakeup Destination delivery budget. |
| `WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY` | `10,000` (clamped `1..250,000`) | Optional global daily Wakeup Destination delivery budget. |

Each verified Wakeup Destination receives its own generated 64-character hex HMAC-SHA256 signing secret returned once upon verification (no shared Worker secret required).
| `GITHUB_API_BASE_URL` | `https://api.github.com` | Optional GitHub REST API base URL override. |
| `GITHUB_OAUTH_BASE_URL` | `https://github.com` | Optional GitHub OAuth web base URL override for `/v1/auth/github/start` and `/v1/auth/github/callback`. |
| `ACCESS_AUD` | Bound by `infra/main.tf` | Cloudflare Access application audience tag bound to `wfg-admin`. |
| `ACCESS_TEAM_DOMAIN` | Bound by `infra/main.tf` | Cloudflare Zero Trust team domain bound to `wfg-admin`. |
| `CONTROL_PLANE` | DO binding (`infra/main.tf`) | Cross-script Durable Object namespace binding to `ControlPlaneDO` on `wfg-gateway`, injected into `wfg-admin` so `GET /` can render aggregate daily budget gauges. |
| `ACCESS_MIN_RSA_MODULUS_BITS` | `2048` (min `2048`) | Optional minimum RSA modulus bit length enforced by `wfg-admin` on Cloudflare Access JWKS keys (set `"3072"` when using >= 3072-bit RSA signing keys). |

Set Gateway secrets using the workspace Wrangler dependency:

```bash
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_WEBHOOK_SECRET
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_CLIENT_SECRET
pnpm --filter @wfg/gateway exec wrangler secret put RELAY_SIGNING_SECRET
```

On the client side, `WFG_GITHUB_CLIENT_ID` is an optional **CLI environment variable** for `wfg setup` Device Flow (not a Gateway Worker secret).

## Stack Overview

- **Cloudflare Workers Gateway**: Native V8 TypeScript entry point handling webhook HMAC verification, `wfg_` Machine Key authentication, OAuth exchange, and routing.
- **SQLite Durable Objects (`RepoHubDO` and `ControlPlaneDO`)**: `RepoHubDO` stores a bounded 24-hour normalized event ring buffer, evaluates wait predicates and durable Detached Waits, maintains the transactional Pull Inbox (`repo_hub_inbox`), coalesces Digest Windows, and pushes updates over Hibernatable WebSockets; `ControlPlaneDO` manages control-plane state including Machine Key records, single-use OAuth state/callback nonces, Official App Relay targets and challenges, verified Wakeup Destinations, active Detached Wait reservations, and daily delivery budgets.
- **OpenTofu TLS, WAF, and Route Parity**: Provisions Workers, Durable Objects, disabled `workers_dev` and `preview_urls`, Cloudflare Access admin protection, zone TLS hardening (`infra/tls.tf`: `ssl = "strict"`, `always_use_https = "on"`, `min_tls_version = "1.2"`, `tls_1_3 = "on"`, and HSTS via `security_header.strict_transport_security` with `max_age = 31536000`, `include_subdomains = true`, `preload = false`, and `nosniff = true`), and Zone WAF allowlists derived from `gateway/src/routes.ts` so unknown paths drop at the Cloudflare edge before invoking metered Workers.
