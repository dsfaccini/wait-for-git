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

Configure these secrets and environment variables on your self-hosted Workers deployment:

- `GITHUB_WEBHOOK_SECRET` — HMAC-SHA256 webhook verification secret matching your GitHub App.
- `RELAY_SIGNING_SECRET` — HMAC secret used to sign Official App Relay forwarded webhook deliveries.
- `RELAY_DEFAULT_MONTHLY_LIMIT` — Optional owner-scoped monthly delivery limit across an owner's Official App Relay targets (default `2,500`, clamped to `<= 2,500`).
- `WFG_GLOBAL_INGEST_PAUSED` — Set to `"true"` to pause webhook ingestion and `/v1/auth/exchange` (`503 service_paused` with `Retry-After: 300`).
- `WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY` — Optional global daily webhook budget (default `250,000`, clamped to `<= 250,000`).
- `WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY` — Optional per-owner daily webhook budget (default `10,000`, clamped to `<= 10,000`).
- `WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY` — Optional global daily `/v1/auth/exchange` budget (default `1,000`, clamped to `<= 1,000`).
- `WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY` — Optional global daily Official App Relay delivery budget (default `25,000`, clamped to `<= 25,000`).
- `GITHUB_API_BASE_URL` — Optional GitHub REST API base URL override (defaults to `https://api.github.com`).
- `ACCESS_AUD` — Cloudflare Access application audience tag bound to `wfg-admin`.
- `ACCESS_TEAM_DOMAIN` — Cloudflare Zero Trust team domain bound to `wfg-admin`.
- `ACCESS_MIN_RSA_MODULUS_BITS` — Optional minimum RSA modulus bit length enforced by `wfg-admin` on Cloudflare Access JWKS keys (default `2048` to match Cloudflare Zero Trust's managed `/cdn-cgi/access/certs` `RS256` keys; set `"3072"` when using >= 3072-bit RSA signing keys).

Set Gateway secrets using the workspace Wrangler dependency:

```bash
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_WEBHOOK_SECRET
pnpm --filter @wfg/gateway exec wrangler secret put RELAY_SIGNING_SECRET
```

On the client side, `WFG_GITHUB_CLIENT_ID` is an optional **CLI environment variable** for `wfg setup` Device Flow (not a Gateway Worker secret).

## Stack Overview

- **Cloudflare Workers Gateway**: Native V8 TypeScript entry point handling webhook HMAC verification, `wfg_` Machine Key authentication, OAuth exchange, and routing.
- **SQLite Durable Objects (`RepoHubDO` and `ControlPlaneDO`)**: `RepoHubDO` stores a bounded 24-hour normalized event ring buffer, evaluates wait predicates, coalesces Digest Windows, and pushes updates over Hibernatable WebSockets; `ControlPlaneDO` manages control-plane state including Machine Key records, single-use OAuth state/callback nonces, and Official App Relay targets and challenges.
- **OpenTofu TLS, WAF, and Route Parity**: Provisions Workers, Durable Objects, disabled `workers_dev` and `preview_urls`, Cloudflare Access admin protection, zone TLS hardening (`infra/tls.tf`: `ssl = "strict"`, `always_use_https = "on"`, `min_tls_version = "1.2"`, `tls_1_3 = "on"`), and Zone WAF allowlists derived from `gateway/src/routes.ts` so unknown paths drop at the Cloudflare edge before invoking metered Workers.
