variable "aws_provider_region" {
  type    = string
  default = "us-west-2"
}
variable "routing_mode" {
  description = "aws_global_accelerator or customer_anycast."
  type        = string
  default     = "aws_global_accelerator"
  validation {
    condition     = contains(["aws_global_accelerator", "customer_anycast"], var.routing_mode)
    error_message = "routing_mode must be aws_global_accelerator or customer_anycast."
  }
}
variable "customer_anycast_ipv4" {
  description = "Operator-owned IPv4 Anycast VIP inside an advertised prefix."
  type        = string
  default     = ""
  validation {
    condition = var.routing_mode != "customer_anycast" || (
      can(cidrhost("${var.customer_anycast_ipv4}/32", 0)) &&
      anytrue([for p in var.advertised_prefixes : can(cidrcontains(p, var.customer_anycast_ipv4)) && cidrcontains(p, var.customer_anycast_ipv4)])
    )
    error_message = "customer_anycast requires an IPv4 address contained in advertised_prefixes."
  }
}
variable "enable_equinix_bgp" {
  description = "Create sessions on existing Equinix Metal devices; does not provision devices or configure BIRD/FRR."
  type        = bool
  default     = false
}
variable "equinix_metal_device_ids" {
  description = "Map of stable edge names to existing Equinix Metal device IDs."
  type        = map(string)
  default     = {}
  validation {
    condition     = !var.enable_equinix_bgp || length(var.equinix_metal_device_ids) > 0
    error_message = "Provide existing Equinix Metal device IDs when enable_equinix_bgp is true."
  }
}
variable "endpoint_region" { type = string }
variable "endpoint_arn" { type = string }
variable "cloudflare_zone_id" { type = string }
variable "route53_zone_id" { type = string }
variable "hostname" {
  type = string
  validation {
    condition     = length(split(".", var.hostname)) >= 3
    error_message = "Use a non-apex hostname such as api.example.com."
  }
}
variable "listener_port" {
  type    = number
  default = 443
  validation {
    condition     = var.listener_port >= 1 && var.listener_port <= 65535
    error_message = "listener_port must be a valid TCP port."
  }
}
variable "bgp_local_as" {
  type = number
  validation {
    condition     = var.bgp_local_as >= 1 && var.bgp_local_as <= 4294967295
    error_message = "bgp_local_as must be a valid 32-bit ASN."
  }
}
variable "bgp_router_id" {
  type = string
  validation {
    condition     = can(cidrhost("${var.bgp_router_id}/32", 0))
    error_message = "bgp_router_id must be IPv4."
  }
}
variable "bgp_peer_ip" {
  type = string
  validation {
    condition     = can(cidrhost("${var.bgp_peer_ip}/32", 0))
    error_message = "bgp_peer_ip must be IPv4."
  }
}
variable "bgp_peer_as" {
  type = number
  validation {
    condition     = var.bgp_peer_as >= 1 && var.bgp_peer_as <= 4294967295
    error_message = "bgp_peer_as must be a valid 32-bit ASN."
  }
}
variable "advertised_prefixes" {
  type        = list(string)
  description = "RIR-allocated IPv4 prefixes with valid ROAs and upstream authorization."
  validation {
    condition = length(var.advertised_prefixes) > 0 && length(var.advertised_prefixes) <= 100 && alltrue([
      for p in var.advertised_prefixes :
      can(cidrhost(p, 0)) && tonumber(split("/", p)[1]) >= 8 && tonumber(split("/", p)[1]) <= 24
    ])
    error_message = "Provide 1-100 allocated IPv4 prefixes between /8 and /24; verify ROA and upstream authorization."
  }
}
