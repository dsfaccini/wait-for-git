resource "cloudflare_workers_script" "gateway" {
  account_id         = var.cloudflare_account_id
  script_name        = var.gateway_script_name
  compatibility_date = var.compatibility_date
  main_module        = "index.js"
  content_file       = var.gateway_bundle_path
  content_sha256     = filesha256(var.gateway_bundle_path)

  limits = {
    cpu_ms = 50
  }

  bindings = [
    {
      name       = "REPO_HUB"
      type       = "durable_object_namespace"
      class_name = "RepoHubDO"
    },
    {
      name       = "CONTROL_PLANE"
      type       = "durable_object_namespace"
      class_name = "ControlPlaneDO"
    }
  ]

  migrations = {
    new_tag            = "v1"
    new_sqlite_classes = ["RepoHubDO", "ControlPlaneDO"]
  }
}

resource "cloudflare_workers_script_subdomain" "gateway" {
  account_id       = var.cloudflare_account_id
  script_name      = cloudflare_workers_script.gateway.script_name
  enabled          = false
  previews_enabled = false
}

resource "cloudflare_workers_custom_domain" "gateway" {
  account_id       = var.cloudflare_account_id
  zone_id          = var.cloudflare_zone_id
  hostname         = "${var.api_subdomain}.${var.domain}"
  service          = cloudflare_workers_script.gateway.script_name
  enabled          = true
  previews_enabled = false
}

resource "cloudflare_workers_script" "site" {
  account_id         = var.cloudflare_account_id
  script_name        = var.site_script_name
  compatibility_date = var.compatibility_date

  assets = {
    directory = var.site_assets_directory
    config = {
      not_found_handling = "404-page"
      html_handling      = "auto-trailing-slash"
      headers            = file("${var.site_assets_directory}/_headers")
    }
  }
}

resource "cloudflare_workers_script_subdomain" "site" {
  account_id       = var.cloudflare_account_id
  script_name      = cloudflare_workers_script.site.script_name
  enabled          = false
  previews_enabled = false
}

resource "cloudflare_workers_custom_domain" "site" {
  account_id       = var.cloudflare_account_id
  zone_id          = var.cloudflare_zone_id
  hostname         = var.domain
  service          = cloudflare_workers_script.site.script_name
  enabled          = true
  previews_enabled = false
}

resource "cloudflare_workers_script" "admin" {
  account_id         = var.cloudflare_account_id
  script_name        = var.admin_script_name
  compatibility_date = var.compatibility_date
  main_module        = "admin.js"
  content_file       = var.admin_bundle_path
  content_sha256     = filesha256(var.admin_bundle_path)

  limits = {
    cpu_ms = 50
  }

  bindings = [
    {
      name = "ACCESS_AUD"
      type = "plain_text"
      text = cloudflare_zero_trust_access_application.admin.aud
    },
    {
      name = "ACCESS_TEAM_DOMAIN"
      type = "plain_text"
      text = var.access_team_domain
    },
    {
      name        = "CONTROL_PLANE"
      type        = "durable_object_namespace"
      class_name  = "ControlPlaneDO"
      script_name = cloudflare_workers_script.gateway.script_name
    }
  ]
}

resource "cloudflare_workers_script_subdomain" "admin" {
  account_id       = var.cloudflare_account_id
  script_name      = cloudflare_workers_script.admin.script_name
  enabled          = false
  previews_enabled = false
}

resource "cloudflare_workers_custom_domain" "admin" {
  account_id       = var.cloudflare_account_id
  zone_id          = var.cloudflare_zone_id
  hostname         = "${var.admin_subdomain}.${var.domain}"
  service          = cloudflare_workers_script.admin.script_name
  enabled          = true
  previews_enabled = false

  lifecycle {
    precondition {
      condition     = lower(var.admin_subdomain) != lower(var.api_subdomain)
      error_message = "admin_subdomain and api_subdomain must be distinct so Gateway and Admin never share a hostname."
    }
  }
}
