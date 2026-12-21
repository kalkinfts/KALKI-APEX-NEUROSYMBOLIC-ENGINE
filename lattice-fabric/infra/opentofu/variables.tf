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
      anytrue([for p in var.advertised_prefixes : try(cidrcontains(p, var.customer_anycast_ipv4), false)])
    )
    error_message = "customer_anycast requires an IPv4 address contained in advertised_prefixes."
  }
}

variable "endpoint_region" {
  type    = string
  default = ""

  validation {
    condition     = var.routing_mode != "aws_global_accelerator" || length(var.endpoint_region) > 0
    error_message = "endpoint_region is required in aws_global_accelerator mode."
  }
}

variable "endpoint_arn" {
  type    = string
  default = ""

  validation {
    condition     = var.routing_mode != "aws_global_accelerator" || length(var.endpoint_arn) > 0
    error_message = "endpoint_arn is required in aws_global_accelerator mode."
  }
}

variable "dns_records" {
  description = "DNS records keyed by repository or service identifier."
  type = map(object({
    hostname           = string
    cloudflare_zone_id = string
    route53_zone_id    = string
  }))

  validation {
    condition = (
      length(var.dns_records) > 0
      && length(distinct([for record in values(var.dns_records) : record.hostname])) == length(var.dns_records)
      && alltrue([
        for record in values(var.dns_records) :
        length(split(".", record.hostname)) >= 3
        && length(trimspace(record.cloudflare_zone_id)) > 0
        && length(trimspace(record.route53_zone_id)) > 0
      ])
    )
    error_message = "Provide unique non-apex hostnames and both DNS zone IDs for every repository/service key."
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
  description = "Local ASN for operator-managed FRR candidate; example default only."
  type        = number
  default     = 65000

  validation {
    condition     = var.bgp_local_as >= 1 && var.bgp_local_as <= 4294967295
    error_message = "bgp_local_as must be a valid 32-bit ASN."
  }
}

variable "bgp_router_id" {
  description = "Router ID for FRR candidate; documentation default only."
  type        = string
  default     = "192.0.2.1"

  validation {
    condition     = can(cidrhost("${var.bgp_router_id}/32", 0))
    error_message = "bgp_router_id must be IPv4."
  }
}

variable "bgp_peer_ip" {
  description = "Upstream peer for FRR candidate; documentation default only."
  type        = string
  default     = "192.0.2.2"

  validation {
    condition     = can(cidrhost("${var.bgp_peer_ip}/32", 0))
    error_message = "bgp_peer_ip must be IPv4."
  }
}

variable "bgp_peer_as" {
  description = "Upstream peer ASN for FRR candidate; example default only."
  type        = number
  default     = 65530

  validation {
    condition     = var.bgp_peer_as >= 1 && var.bgp_peer_as <= 4294967295
    error_message = "bgp_peer_as must be a valid 32-bit ASN."
  }
}

variable "advertised_prefixes" {
  type        = list(string)
  default     = []
  description = "RIR-allocated IPv4 prefixes with valid ROAs and upstream authorization."

  validation {
    condition = (
      (var.routing_mode != "customer_anycast" || length(var.advertised_prefixes) > 0)
      && length(var.advertised_prefixes) <= 100
      && alltrue([
        for p in var.advertised_prefixes :
        can(cidrhost(p, 0)) && try(tonumber(split("/", p)[1]) >= 8 && tonumber(split("/", p)[1]) <= 24, false)
      ])
    )
    error_message = "Customer Anycast requires 1-100 allocated IPv4 prefixes between /8 and /24 with valid ROAs and upstream authorization."
  }
}
