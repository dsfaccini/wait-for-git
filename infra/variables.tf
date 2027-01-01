variable "cloudflare_account_id" {
  description = "Cloudflare account identifier owning the Gateway, site, and admin Workers."
  type        = string

  validation {
    condition     = length(trimspace(var.cloudflare_account_id)) > 0
    error_message = "cloudflare_account_id must not be empty."
  }
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone identifier for the primary domain (default waitforgit.dev)."
  type        = string

  validation {
    condition     = length(trimspace(var.cloudflare_zone_id)) > 0
    error_message = "cloudflare_zone_id must not be empty."
  }
}

variable "domain" {
  description = "Primary domain serving the Gateway, static docs site, and admin endpoint."
  type        = string
  default     = "waitforgit.dev"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.domain))
    error_message = "domain must be a lowercase bare DNS hostname such as waitforgit.dev or example.com."
  }
}

variable "gateway_script_name" {
  description = "Cloudflare Worker script name for the Gateway."
  type        = string
  default     = "wfg-gateway"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.gateway_script_name))
    error_message = "gateway_script_name must use lowercase alphanumeric characters and hyphens without a leading or trailing hyphen."
  }
}

variable "site_script_name" {
  description = "Cloudflare Worker script name for the pure static-assets docs site."
  type        = string
  default     = "wfg-site"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.site_script_name))
    error_message = "site_script_name must use lowercase alphanumeric characters and hyphens without a leading or trailing hyphen."
  }
}

variable "admin_script_name" {
  description = "Cloudflare Worker script name for the isolated Access-protected admin Worker."
  type        = string
  default     = "wfg-admin"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.admin_script_name))
    error_message = "admin_script_name must use lowercase alphanumeric characters and hyphens without a leading or trailing hyphen."
  }
}

variable "api_subdomain" {
  description = "Subdomain label for the Gateway API hostname."
  type        = string
  default     = "api"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.api_subdomain))
    error_message = "api_subdomain must be a valid lowercase DNS label."
  }
}

variable "admin_subdomain" {
  description = "Subdomain label for the Access-protected admin hostname."
  type        = string
  default     = "admin"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.admin_subdomain))
    error_message = "admin_subdomain must be a valid lowercase DNS label."
  }
}

variable "compatibility_date" {
  description = "Cloudflare Workers runtime compatibility date."
  type        = string
  default     = "2026-12-01"

  validation {
    condition     = can(regex("^\\d{4}-\\d{2}-\\d{2}$", var.compatibility_date))
    error_message = "compatibility_date must use YYYY-MM-DD format."
  }
}

variable "gateway_bundle_path" {
  description = "Path to the built Gateway ES module bundle."
  type        = string
  default     = "../gateway/dist/index.js"
}

variable "admin_bundle_path" {
  description = "Path to the built admin Worker ES module bundle."
  type        = string
  default     = "../gateway/dist/admin.js"
}

variable "site_assets_directory" {
  description = "Path to the static docs assets directory deployed by the site Worker."
  type        = string
  default     = "../site/public"
}

variable "site_headers_file" {
  description = "Path to the Cloudflare static-assets _headers file attached via assets.config.headers."
  type        = string
  default     = "../site/_headers"
}

variable "trusted_worker_upstream_zones" {
  description = "Additional Cloudflare zones permitted to invoke this Gateway via Worker-to-Worker requests. Official App Relay self-hosters add \"waitforgit.dev\"; Sovereign App deployments keep this empty."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for z in var.trusted_worker_upstream_zones :
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", z))
    ])
    error_message = "Every entry in trusted_worker_upstream_zones must be a lowercase bare DNS hostname."
  }
}

variable "admin_allowed_emails" {
  description = "Email addresses allowed by the Cloudflare Access policy protecting the admin hostname."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for email in var.admin_allowed_emails :
      can(regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$", email))
    ])
    error_message = "Every entry in admin_allowed_emails must be a valid email address without whitespace."
  }
}

variable "admin_allowed_email_domains" {
  description = "Email domains allowed by the Cloudflare Access policy protecting the admin hostname."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for domain in var.admin_allowed_email_domains :
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", domain))
    ])
    error_message = "Every entry in admin_allowed_email_domains must be a lowercase bare DNS hostname without @ or whitespace."
  }
}

variable "admin_allowed_idps" {
  description = "Optional Cloudflare Access identity provider UUIDs allowed on the admin application. auto_redirect_to_identity enables automatically when exactly one IdP is specified."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for idp in var.admin_allowed_idps :
      can(regex("^[^\\s]+$", idp))
    ])
    error_message = "Every entry in admin_allowed_idps must be a non-empty identifier without whitespace."
  }
}

variable "admin_session_duration" {
  description = "Session duration for the Cloudflare Access application protecting the admin hostname."
  type        = string
  default     = "12h"

  validation {
    condition     = can(regex("^[1-9][0-9]*[smh]$", var.admin_session_duration))
    error_message = "admin_session_duration must be a positive duration such as 30m, 12h, or 24h."
  }
}

variable "access_team_domain" {
  description = "Cloudflare Zero Trust team domain (for example example.cloudflareaccess.com) used by the admin Worker to verify Cf-Access-Jwt-Assertion."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.cloudflareaccess\\.com$", var.access_team_domain))
    error_message = "access_team_domain must match <team>.cloudflareaccess.com."
  }
}

variable "rate_limit_requests_per_10s" {
  description = "Maximum requests per 10-second window per colo and client IP on sensitive Gateway routes."
  type        = number
  default     = 20

  validation {
    condition     = var.rate_limit_requests_per_10s >= 1 && floor(var.rate_limit_requests_per_10s) == var.rate_limit_requests_per_10s
    error_message = "rate_limit_requests_per_10s must be a positive integer."
  }
}
