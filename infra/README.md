# OpenTofu Infrastructure (`infra/`)

Provisions a `wait-for-git` deployment on Cloudflare using the `cloudflare/cloudflare` v5 provider:

- **Gateway Worker (`wfg-gateway`)**: hosts the Gateway entry point and SQLite-backed `RepoHubDO` (`RepoHub`) and `ControlPlaneDO` Durable Objects on `api.<domain>`.
- **Site Worker (`wfg-site`)**: pure static-assets Worker (no script bundle) serving docs on `<domain>` with `site/_headers` attached via `assets.config.headers` and `llms.txt`, `.md`, `.txt`, `.json`, `.xml`, and bot access left open.
- **Admin Worker (`wfg-admin`)**: isolated Worker on `admin.<domain>` behind Cloudflare Access, receiving `ACCESS_AUD`, `ACCESS_TEAM_DOMAIN`, and a cross-script `CONTROL_PLANE` Durable Object binding to `ControlPlaneDO` on `wfg-gateway`. Serves an Access-authenticated read-only HTML operator status dashboard on `GET /`, `GET /robots.txt`, `GET /healthz`, and `GET /v1/admin/session`.
- **Disabled default URLs**: `workers_dev` and `preview_urls` are disabled on every Worker (`enabled = false`, `previews_enabled = false` on `cloudflare_workers_script_subdomain`, and `previews_enabled = false` on custom domains).
- **Zone WAF rulesets (`waf.tf`)**: Cloudflare Free-plan custom and rate-limiting rulesets derived from `gateway/src/routes.ts`.
- **Zone TLS hardening (`tls.tf`)**: enforces `ssl = "strict"`, `always_use_https = "on"`, `min_tls_version = "1.2"`, `tls_1_3 = "on"`, and HSTS (`security_header.strict_transport_security`: `max_age = 31536000`, `include_subdomains = true`, `preload = false`, `nosniff = true`) on the zone via `cloudflare_zone_setting`.

## Prerequisites

- OpenTofu `>= 1.8.0`
- Built Worker bundles at `gateway/dist/index.js` and `gateway/dist/admin.js` (generated with `pnpm --filter @wfg/gateway run build`), and static assets in `site/public` (or override `gateway_bundle_path`, `admin_bundle_path`, and `site_assets_directory`)
- `CLOUDFLARE_API_TOKEN` exported in the environment with:
  - Account: Workers Scripts (Edit), Access: Apps and Policies (Edit)
  - Zone: Zone (Read), Workers Routes (Edit), Zone WAF (Edit), Zone Settings (Edit)

## Deploying

```sh
cp infra/terraform.tfvars.example infra/terraform.tfvars
# Edit infra/terraform.tfvars with your account ID, zone ID, domain, team domain, and Access allowlist.

tofu -chdir=infra init
tofu -chdir=infra plan
tofu -chdir=infra apply
```

Cloudflare allows one `kind = "zone"` entrypoint ruleset per phase (`http_request_firewall_custom`, `http_ratelimit`); zones with existing dashboard rules in either phase must `tofu import` them before `apply`.

### Gateway Secrets and Environment Variables

Configure runtime secrets and variables on `wfg-gateway` (and `wfg-admin` for Access JWT verification):

- `GITHUB_WEBHOOK_SECRET`: HMAC-SHA256 webhook verification secret matching your GitHub App.
- `GITHUB_CLIENT_ID`: Optional GitHub App OAuth client ID for Web OAuth `/v1/auth/github/start` and `/v1/auth/github/callback` (defaults to the official app client ID `Iv23ligue05Cj4yzMH3I`).
- `GITHUB_CLIENT_SECRET`: Optional GitHub App OAuth client secret enabling Web OAuth code exchange on `/v1/auth/github/callback`. When unset, `/v1/auth/github/start` fails closed with `503 web_oauth_not_configured` while CLI Device Flow continues working.
- `CONSOLE_ORIGIN`: Optional authoritative comma-separated HTTPS origin allowlist for CORS and OAuth `return_origin`. When unset or blank, defaults strictly to `https://waitforgit.dev`. When set, replaces `https://waitforgit.dev` (include it explicitly only if you want both hosted and self-hosted consoles allowed); invalid entries fail closed (`503 web_oauth_misconfigured` on Web OAuth and CORS denied for all origins). The first listed origin is the primary console link target.
- `RELAY_SIGNING_SECRET`: HMAC secret used to sign Official App Relay forwarded webhook deliveries.
- `RELAY_DEFAULT_MONTHLY_LIMIT`: Optional owner-scoped monthly delivery limit across an owner's Official App Relay targets (default `2,500`, clamped to `<= 2,500`).
- `WFG_GLOBAL_INGEST_PAUSED`: Set to `"true"` to pause webhook ingestion and `/v1/auth/exchange` (`503 service_paused` with `Retry-After: 300`).
- `WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY`: Optional global daily webhook budget (default `250,000`, clamped to `<= 250,000`).
- `WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY`: Optional per-owner daily webhook budget (default `10,000`, clamped to `<= 10,000`).
- `WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY`: Optional global daily `/v1/auth/exchange` budget (default `1,000`, clamped to `<= 1,000`).
- `WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY`: Optional global daily Official App Relay delivery budget (default `25,000`, clamped to `<= 25,000`).
- `WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER`: Optional per-owner active detached-wait cap (default `5`, clamped to `1..1,000`).
- `WFG_INBOX_RETENTION_HOURS`: Optional detached-wait inbox retention window in hours (default `24`, clamped to `1..168`).
- `WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY`: Optional per-owner daily wakeup delivery budget (default `100`, clamped to `1..10,000`).
- `WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY`: Optional global daily wakeup delivery budget (default `10,000`, clamped to `1..250,000`).
- `GITHUB_API_BASE_URL`: Optional GitHub REST API base URL override (defaults to `https://api.github.com`).
- `GITHUB_OAUTH_BASE_URL`: Optional GitHub OAuth web base URL override for `/v1/auth/github/start` and `/v1/auth/github/callback` (defaults to `https://github.com`).
- `ACCESS_AUD`: Cloudflare Access application audience tag bound to `wfg-admin` by `infra/main.tf`.
- `ACCESS_TEAM_DOMAIN`: Cloudflare Zero Trust team domain bound to `wfg-admin` by `infra/main.tf`.
- `CONTROL_PLANE`: Cross-script Durable Object namespace binding to `ControlPlaneDO` on `wfg-gateway`, injected into `wfg-admin` by `infra/main.tf` so `GET /` can render aggregate daily budget gauges.
- `ACCESS_MIN_RSA_MODULUS_BITS`: Optional minimum RSA modulus bit length enforced by `wfg-admin` on Cloudflare Access JWKS keys (default `2048` to match Cloudflare Zero Trust's managed `/cdn-cgi/access/certs` `RS256` keys; set `"3072"` when using >= 3072-bit RSA signing keys).

Set Gateway secrets via the workspace Wrangler dependency (never via `npx`, `pnpx`, or `bunx`):

```sh
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_WEBHOOK_SECRET
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_CLIENT_SECRET
pnpm --filter @wfg/gateway exec wrangler secret put RELAY_SIGNING_SECRET
```

On the client side, `WFG_GITHUB_CLIENT_ID` is an optional **CLI environment variable** used by `wfg setup` for GitHub OAuth Device Flow (not a Gateway Worker secret).

### Official App Relay vs Sovereign App

- **Official App Relay**: set `trusted_worker_upstream_zones = ["waitforgit.dev"]` so webhooks forwarded by the official `wait-for-git` GitHub App bypass the foreign-Worker `managed_challenge` rule, then verify your Gateway domain via `POST https://api.<domain>/v1/relay/verify`.
- **Sovereign App**: leave `trusted_worker_upstream_zones = []` so GitHub delivers webhooks directly to your Gateway (`cf.worker.upstream_zone == ""`). Generate the minimal read-only GitHub App Manifest JSON with:

  ```sh
  wfg setup --self-hosted --own-app --gateway-url https://api.<domain> --print-manifest
  ```

## Origin Access JWT Verification

`cloudflare_zero_trust_access_application.admin` protects `admin.<domain>` at the Cloudflare edge, and `main.tf` injects its computed `aud` (`ACCESS_AUD`) and `var.access_team_domain` (`ACCESS_TEAM_DOMAIN`) into `wfg-admin`. The admin Worker must verify the `Cf-Access-Jwt-Assertion` header against those bindings on every request so origin security does not rely on edge routing alone.

## WAF Free-Plan Constraints and Route Parity

`infra/waf.tf` stays within Cloudflare Free-plan limits:

- 5 custom firewall rules (limit: 5, including `wfg_api_edge_precheck`) and 1 rate-limiting rule (limit: 1, `period = 10`, `mitigation_timeout = 10`, `rate_limit_requests_per_10s = 20`, `action = "block"`, `characteristics = ["cf.colo.id", "ip.src"]`)
- `/v1/auth/github/start` is allowlisted as a non-foreign-Worker `GET` route, and CORS preflight `OPTIONS` requests are allowed on `/v1/auth/exchange`, `/v1/state`, `/v1/keys`, `/v1/relay/verify`, `/v1/waits`, `/v1/inbox`, and `/v1/destinations` when an `Origin` header is present (the edge precheck skips the `Authorization` requirement on `OPTIONS` and blocks `OPTIONS` requests missing `Origin`)
- Every expression under 4,096 characters, zero `matches` regex operators, zero Enterprise-only `http.request.body.size` checks, and zero Enterprise-only `log` actions
- Worker CPU budgets set to `cpu_ms = 50` on `wfg-gateway` and `wfg-admin`
- No shared Cloudflare IPs in allow/skip rules and no blocking or trusting of `2a06:98c0:3600::103` (or blocking `2a06:98c0::/29`)

When changing `gateway/src/routes.ts`, update `infra/waf.tf` in the same pull request and run:

```sh
tofu -chdir=infra init -backend=false
tofu -chdir=infra fmt -check -recursive
tofu -chdir=infra validate
pnpm --filter @wfg/gateway run check
```

`gateway/src/waf/waf-parity.test.ts` parses `infra/waf.tf` and enforces exact parity with `buildGatewayWafRules` and `buildGatewayRateLimitRule`.
