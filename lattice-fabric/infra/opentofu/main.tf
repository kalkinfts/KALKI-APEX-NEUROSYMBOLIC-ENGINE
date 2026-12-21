resource "aws_globalaccelerator_accelerator" "kalki" {
  name            = "kalki-sovereign-egress"
  enabled         = true
  ip_address_type = "IPV4"

  attributes {
    flow_logs_enabled = false
  }
}

resource "aws_globalaccelerator_listener" "https" {
  accelerator_arn = aws_globalaccelerator_accelerator.kalki.id
  protocol        = "TCP"

  port_range {
    from_port = var.listener_port
    to_port   = var.listener_port
  }
}

resource "aws_globalaccelerator_endpoint_group" "primary" {
  listener_arn                  = aws_globalaccelerator_listener.https.id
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
  zone_id = var.cloudflare_zone_id
  name    = var.hostname
  type    = "CNAME"
  value   = aws_globalaccelerator_accelerator.kalki.dns_name
  ttl     = 60
  proxied = false
}

resource "aws_route53_record" "accelerator" {
  zone_id = var.route53_zone_id
  name    = var.hostname
  type    = "CNAME"
  ttl     = 60
  records = [aws_globalaccelerator_accelerator.kalki.dns_name]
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
