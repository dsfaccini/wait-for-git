output "gateway_hostname" {
  description = "Custom domain hostname serving the Gateway Worker."
  value       = cloudflare_workers_custom_domain.gateway.hostname
}

output "site_hostname" {
  description = "Custom domain hostname serving the static docs site Worker."
  value       = cloudflare_workers_custom_domain.site.hostname
}

output "admin_hostname" {
  description = "Custom domain hostname serving the Access-protected admin Worker."
  value       = cloudflare_workers_custom_domain.admin.hostname
}

output "admin_access_aud" {
  description = "Cloudflare Access application audience tag bound to wfg-admin for Cf-Access-Jwt-Assertion verification."
  value       = cloudflare_zero_trust_access_application.admin.aud
}

output "admin_access_application_id" {
  description = "Cloudflare Access application identifier protecting the admin hostname."
  value       = cloudflare_zero_trust_access_application.admin.id
}

output "waf_custom_ruleset_id" {
  description = "Zone custom WAF ruleset identifier."
  value       = cloudflare_ruleset.gateway_waf_custom.id
}

output "waf_ratelimit_ruleset_id" {
  description = "Zone rate-limiting ruleset identifier."
  value       = cloudflare_ruleset.gateway_waf_ratelimit.id
}
