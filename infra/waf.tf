locals {
  api_host                    = lower("${var.api_subdomain}.${var.domain}")
  admin_host                  = lower("${var.admin_subdomain}.${var.domain}")
  allowed_upstream_zones_expr = join(" ", [for z in distinct(concat(["", lower(var.domain)], [for tz in var.trusted_worker_upstream_zones : lower(tz)])) : format("\"%s\"", z)])
}

# Cloudflare Free-plan custom WAF ruleset (<= 5 rules, each expression < 4,096 chars).
# Static docs on var.domain stay open to .md, .txt, .json, .xml, llms.txt, cf.client.bot,
# and third-party doc-fetching Workers. Keep exact route parity with gateway/src/routes.ts.
resource "cloudflare_ruleset" "gateway_waf_custom" {
  zone_id     = var.cloudflare_zone_id
  name        = "wfg-gateway-custom-waf"
  description = "Closed route allowlist, path-probe blocking, and foreign Worker controls for the Gateway and admin hostnames."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = [
    {
      ref         = "wfg_api_block_path_probes"
      description = "Block path traversal, double-slash, null-byte, backslash, and percent-encoded path probes on the Gateway hostname."
      action      = "block"
      enabled     = true
      expression  = "(lower(http.host) eq \"${local.api_host}\" and (lower(raw.http.request.uri.path) contains \"..\" or lower(raw.http.request.uri.path) contains \"//\" or lower(raw.http.request.uri.path) contains \"%2e\" or lower(raw.http.request.uri.path) contains \"%2f\" or lower(raw.http.request.uri.path) contains \"%5c\" or lower(raw.http.request.uri.path) contains \"%00\" or lower(raw.http.request.uri.path) contains \"\\\\\" or lower(raw.http.request.uri.path) contains \"%\" or lower(http.request.uri.path) contains \"..\" or lower(http.request.uri.path) contains \"//\" or lower(http.request.uri.path) contains \"%2e\" or lower(http.request.uri.path) contains \"%2f\" or lower(http.request.uri.path) contains \"%5c\" or lower(http.request.uri.path) contains \"%00\" or lower(http.request.uri.path) contains \"\\\\\"))"
    },
    {
      ref         = "wfg_api_closed_route_allowlist"
      description = "Allow only exact GATEWAY_ROUTES paths and HTTP methods on the Gateway hostname."
      action      = "block"
      enabled     = true
      expression  = "(lower(http.host) eq \"${local.api_host}\" and not ((http.request.uri.path eq \"/healthz\" and raw.http.request.uri.path eq \"/healthz\" and http.request.method eq \"GET\") or (http.request.uri.path eq \"/webhooks/github\" and raw.http.request.uri.path eq \"/webhooks/github\" and http.request.method eq \"POST\") or (http.request.uri.path eq \"/v1/auth/github/start\" and raw.http.request.uri.path eq \"/v1/auth/github/start\" and http.request.method eq \"GET\") or (http.request.uri.path eq \"/v1/auth/github/callback\" and raw.http.request.uri.path eq \"/v1/auth/github/callback\" and http.request.method eq \"GET\") or (http.request.uri.path eq \"/v1/auth/exchange\" and raw.http.request.uri.path eq \"/v1/auth/exchange\" and http.request.method in {\"POST\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/connect\" and raw.http.request.uri.path eq \"/v1/connect\" and http.request.method eq \"GET\") or (http.request.uri.path eq \"/v1/state\" and raw.http.request.uri.path eq \"/v1/state\" and http.request.method in {\"GET\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/keys\" and raw.http.request.uri.path eq \"/v1/keys\" and http.request.method in {\"GET\" \"POST\" \"DELETE\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/relay/verify\" and raw.http.request.uri.path eq \"/v1/relay/verify\" and http.request.method in {\"POST\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/waits\" and raw.http.request.uri.path eq \"/v1/waits\" and http.request.method in {\"GET\" \"POST\" \"DELETE\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/inbox\" and raw.http.request.uri.path eq \"/v1/inbox\" and http.request.method in {\"GET\" \"POST\" \"OPTIONS\"}) or (http.request.uri.path eq \"/v1/destinations\" and raw.http.request.uri.path eq \"/v1/destinations\" and http.request.method in {\"GET\" \"POST\" \"DELETE\" \"OPTIONS\"})))"
    },
    {
      ref         = "wfg_api_edge_precheck"
      description = "Drop oversized queries, non-zero GET bodies, and requests missing required route headers at the Cloudflare edge."
      action      = "block"
      enabled     = true
      expression  = "(lower(http.host) eq \"${local.api_host}\" and (len(http.request.uri.query) gt 4096 or (http.request.method eq \"GET\" and has_key(http.request.headers, \"content-length\") and http.request.headers[\"content-length\"][0] ne \"0\") or (http.request.uri.path eq \"/webhooks/github\" and (not has_key(http.request.headers, \"x-hub-signature-256\") or not starts_with(lower(http.request.headers[\"x-hub-signature-256\"][0]), \"sha256=\") or not has_key(http.request.headers, \"x-github-event\") or not has_key(http.request.headers, \"x-github-delivery\") or not has_key(http.request.headers, \"content-type\") or not starts_with(lower(http.request.headers[\"content-type\"][0]), \"application/json\"))) or (http.request.uri.path in {\"/v1/connect\" \"/v1/state\" \"/v1/keys\" \"/v1/relay/verify\" \"/v1/waits\" \"/v1/inbox\" \"/v1/destinations\"} and http.request.method ne \"OPTIONS\" and (not has_key(http.request.headers, \"authorization\") or not starts_with(lower(http.request.headers[\"authorization\"][0]), \"bearer wfg_\"))) or (http.request.uri.path in {\"/v1/auth/exchange\" \"/v1/state\" \"/v1/keys\" \"/v1/relay/verify\" \"/v1/waits\" \"/v1/inbox\" \"/v1/destinations\"} and http.request.method eq \"OPTIONS\" and not has_key(http.request.headers, \"origin\")) or (http.request.uri.path eq \"/v1/connect\" and (not has_key(http.request.headers, \"upgrade\") or lower(http.request.headers[\"upgrade\"][0]) ne \"websocket\")) or (http.request.uri.path in {\"/v1/auth/exchange\" \"/v1/keys\" \"/v1/relay/verify\" \"/v1/waits\" \"/v1/inbox\" \"/v1/destinations\"} and http.request.method eq \"POST\" and (not has_key(http.request.headers, \"content-type\") or not starts_with(lower(http.request.headers[\"content-type\"][0]), \"application/json\")))))"
    },
    {
      ref         = "wfg_block_foreign_workers"
      description = "Block untrusted foreign Cloudflare Workers on non-exempt Gateway routes and on the admin hostname."
      action      = "block"
      enabled     = true
      expression  = "(not (lower(cf.worker.upstream_zone) in {${local.allowed_upstream_zones_expr}}) and ((lower(http.host) eq \"${local.api_host}\" and not ((http.request.uri.path eq \"/webhooks/github\" and raw.http.request.uri.path eq \"/webhooks/github\" and http.request.method eq \"POST\") or (http.request.uri.path eq \"/v1/auth/github/callback\" and raw.http.request.uri.path eq \"/v1/auth/github/callback\" and http.request.method eq \"GET\"))) or lower(http.host) eq \"${local.admin_host}\"))"
    },
    {
      ref         = "wfg_challenge_foreign_workers_webhooks"
      description = "Apply managed challenge to untrusted foreign Cloudflare Workers targeting webhook or OAuth callback endpoints."
      action      = "managed_challenge"
      enabled     = true
      expression  = "(lower(http.host) eq \"${local.api_host}\" and not (lower(cf.worker.upstream_zone) in {${local.allowed_upstream_zones_expr}}) and ((http.request.uri.path eq \"/webhooks/github\" and raw.http.request.uri.path eq \"/webhooks/github\" and http.request.method eq \"POST\") or (http.request.uri.path eq \"/v1/auth/github/callback\" and raw.http.request.uri.path eq \"/v1/auth/github/callback\" and http.request.method eq \"GET\")))"
    }
  ]
}

# Cloudflare Free-plan rate-limiting ruleset (1 rule, 10s period, 10s mitigation timeout, block action).
resource "cloudflare_ruleset" "gateway_waf_ratelimit" {
  zone_id     = var.cloudflare_zone_id
  name        = "wfg-gateway-ratelimit"
  description = "Burst rate limit on Gateway API endpoints excluding GitHub webhook deliveries."
  kind        = "zone"
  phase       = "http_ratelimit"

  rules = [
    {
      ref         = "wfg_api_burst_ratelimit"
      description = "Rate limit Gateway API routes (excluding /webhooks/github) per Cloudflare colo and client IP."
      action      = "block"
      enabled     = true
      expression  = "(lower(http.host) eq \"${local.api_host}\" and http.request.uri.path in {\"/healthz\" \"/v1/auth/github/start\" \"/v1/auth/github/callback\" \"/v1/auth/exchange\" \"/v1/connect\" \"/v1/state\" \"/v1/keys\" \"/v1/relay/verify\" \"/v1/waits\" \"/v1/inbox\" \"/v1/destinations\"})"

      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 10
        requests_per_period = var.rate_limit_requests_per_10s
        mitigation_timeout  = 10
      }
    }
  ]
}
