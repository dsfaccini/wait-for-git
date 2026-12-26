resource "cloudflare_zero_trust_access_policy" "admin_allow" {
  account_id = var.cloudflare_account_id
  name       = "${var.admin_script_name}-allow"
  decision   = "allow"

  include = concat(
    [
      for email in var.admin_allowed_emails : {
        email        = { email = email }
        email_domain = null
      }
    ],
    [
      for domain in var.admin_allowed_email_domains : {
        email        = null
        email_domain = { domain = domain }
      }
    ]
  )

  lifecycle {
    precondition {
      condition     = length(var.admin_allowed_emails) + length(var.admin_allowed_email_domains) > 0
      error_message = "Set at least one entry in admin_allowed_emails or admin_allowed_email_domains before applying the admin Access policy."
    }
  }
}

resource "cloudflare_zero_trust_access_application" "admin" {
  account_id                 = var.cloudflare_account_id
  name                       = var.admin_script_name
  domain                     = "${var.admin_subdomain}.${var.domain}"
  type                       = "self_hosted"
  session_duration           = var.admin_session_duration
  allowed_idps               = length(var.admin_allowed_idps) > 0 ? toset(var.admin_allowed_idps) : null
  auto_redirect_to_identity  = length(var.admin_allowed_idps) == 1
  enable_binding_cookie      = true
  http_only_cookie_attribute = true
  same_site_cookie_attribute = "lax"

  policies = [
    {
      id         = cloudflare_zero_trust_access_policy.admin_allow.id
      precedence = 1
    }
  ]
}
