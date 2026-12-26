# OpenTofu Infrastructure (`infra/`)

Provisions a `wait-for-git` deployment on Cloudflare using the `cloudflare/cloudflare` v5 provider:

- **Gateway Worker (`wfg-gateway`)**: hosts the Gateway entry point and SQLite-backed `RepoHubDO` (`RepoHub`) and `ControlPlaneDO` Durable Objects on `api.<domain>`.
- **Site Worker (`wfg-site`)**: pure static-assets Worker (no script bundle) serving docs on `<domain>` with `llms.txt`, `.md`, `.txt`, `.json`, `.xml`, and bot access left open.
- **Admin Worker (`wfg-admin`)**: isolated Worker on `admin.<domain>` behind Cloudflare Access, receiving `ACCESS_AUD` and `ACCESS_TEAM_DOMAIN` bindings for origin JWT verification.
- **Disabled default URLs**: `workers_dev` and `preview_urls` are disabled on every Worker (`enabled = false`, `previews_enabled = false` on `cloudflare_workers_script_subdomain`, and `previews_enabled = false` on custom domains).
- **Zone WAF rulesets (`waf.tf`)**: Cloudflare Free-plan custom and rate-limiting rulesets derived from `gateway/src/routes.ts`.

## Prerequisites

- OpenTofu `>= 1.8.0`
- Built Worker bundles at `gateway/dist/index.js` and `gateway/dist/admin.js`, and static assets in `site/public` (or override `gateway_bundle_path`, `admin_bundle_path`, and `site_assets_directory`)
- `CLOUDFLARE_API_TOKEN` exported in the environment with:
  - Account: Workers Scripts (Edit), Access: Apps and Policies (Edit)
  - Zone: Zone (Read), Workers Routes (Edit), Zone WAF (Edit)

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
- `RELAY_SIGNING_SECRET`: HMAC secret used to sign Official App Relay forwarded webhook deliveries.
- `RELAY_DEFAULT_MONTHLY_LIMIT`: Optional default monthly delivery limit per Official App Relay target.
- `GITHUB_API_BASE_URL`: Optional GitHub REST API base URL override (defaults to `https://api.github.com`).
- `ACCESS_AUD`: Cloudflare Access application audience tag bound to `wfg-admin` by `infra/main.tf`.
- `ACCESS_TEAM_DOMAIN`: Cloudflare Zero Trust team domain bound to `wfg-admin` by `infra/main.tf`.

Set Gateway secrets via the workspace Wrangler dependency (never via `npx`, `pnpx`, or `bunx`):

```sh
pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_WEBHOOK_SECRET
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

- 4 custom firewall rules (limit: 5) and 1 rate-limiting rule (limit: 1, `period = 10`, `mitigation_timeout = 10`, `action = "block"`, `characteristics = ["cf.colo.id", "ip.src"]`)
- Every expression under 4,096 characters, zero `matches` regex operators, and zero Enterprise-only `log` actions
- No shared Cloudflare IPs in allow/skip rules and no blocking or trusting of `2a06:98c0:3600::103` (or blocking `2a06:98c0::/29`)

When changing `gateway/src/routes.ts`, update `infra/waf.tf` in the same pull request and run:

```sh
tofu -chdir=infra init -backend=false
tofu -chdir=infra fmt -check -recursive
tofu -chdir=infra validate
pnpm --filter @wfg/gateway run check
```

`gateway/src/waf/waf-parity.test.ts` parses `infra/waf.tf` and enforces exact parity with `buildGatewayWafRules` and `buildGatewayRateLimitRule`.
