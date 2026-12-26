variable "cloudflare_account_id" {
  description = "Cloudflare account identifier owning the Gateway and site Workers."
  type        = string
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone identifier for the primary domain (default waitforgit.dev)."
  type        = string
}

variable "domain" {
  description = "Primary domain serving the Gateway and static docs site."
  type        = string
  default     = "waitforgit.dev"
}
