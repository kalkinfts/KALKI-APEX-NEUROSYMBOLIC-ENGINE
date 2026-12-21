resource "aws_globalaccelerator_accelerator" "kalki" {
  count           = var.routing_mode == "aws_global_accelerator" ? 1 : 0
  name            = "kalki-sovereign-egress"
  enabled         = true
  ip_address_type = "IPV4"
  attributes { flow_logs_enabled = false }
}
resource "aws_globalaccelerator_listener" "https" {
  count           = var.routing_mode == "aws_global_accelerator" ? 1 : 0
  accelerator_arn = aws_globalaccelerator_accelerator.kalki[0].id
  protocol        = "TCP"
  port_range {
    from_port = var.listener_port
    to_port   = var.listener_port
  }
}
resource "aws_globalaccelerator_endpoint_group" "primary" {
  count                         = var.routing_mode == "aws_global_accelerator" ? 1 : 0
  listener_arn                  = aws_globalaccelerator_listener.https[0].id
  endpoint_group_region         = var.endpoint_region
  traffic_dial_percentage       = 100
  health_check_protocol         = "HTTPS"
  health_check_port             = var.listener_port
  health_check_path             = "/health"
  health_check_interval_seconds = 30
  threshold_count               = 3
  endpoint_configuration {
    endpoint_id = var.endpoint_arn
    weight      = 100
  }
}
resource "cloudflare_record" "accelerator" {
  count   = var.routing_mode == "aws_global_accelerator" ? 1 : 0
  zone_id = var.cloudflare_zone_id
  name    = var.hostname
  type    = "CNAME"
  value   = aws_globalaccelerator_accelerator.kalki[0].dns_name
  ttl     = 60
  proxied = false
}
resource "aws_route53_record" "accelerator" {
  count   = var.routing_mode == "aws_global_accelerator" ? 1 : 0
  zone_id = var.route53_zone_id
  name    = var.hostname
  type    = "CNAME"
  ttl     = 60
  records = [aws_globalaccelerator_accelerator.kalki[0].dns_name]
}
resource "cloudflare_record" "customer_anycast" {
  count   = var.routing_mode == "customer_anycast" ? 1 : 0
  zone_id = var.cloudflare_zone_id
  name    = var.hostname
  type    = "A"
  value   = var.customer_anycast_ipv4
  ttl     = 60
  proxied = false
}
resource "aws_route53_record" "customer_anycast" {
  count   = var.routing_mode == "customer_anycast" ? 1 : 0
  zone_id = var.route53_zone_id
  name    = var.hostname
  type    = "A"
  ttl     = 60
  records = [var.customer_anycast_ipv4]
}
resource "equinix_metal_bgp_session" "edge" {
  for_each       = var.enable_equinix_bgp ? var.equinix_metal_device_ids : {}
  device_id      = each.value
  address_family = "ipv4"
  default_route  = false
}
locals {
  frr_config = templatefile("${path.module}/templates/frr-anycast.conf.tftpl", {
    local_as            = var.bgp_local_as
    router_id           = var.bgp_router_id
    peer_ip             = var.bgp_peer_ip
    peer_as             = var.bgp_peer_as
    advertised_prefixes = var.advertised_prefixes
  })
}
