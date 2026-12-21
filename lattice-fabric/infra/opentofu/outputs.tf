output "global_accelerator_dns_name" {
  value = try(aws_globalaccelerator_accelerator.kalki[0].dns_name, null)
}
output "global_accelerator_ip_sets" {
  value = try(aws_globalaccelerator_accelerator.kalki[0].ip_sets, [])
}
output "cloudflare_record" {
  value = var.routing_mode == "aws_global_accelerator" ? try(cloudflare_record.accelerator[0].hostname, null) : try(cloudflare_record.customer_anycast[0].hostname, null)
}
output "route53_record_fqdn" {
  value = var.routing_mode == "aws_global_accelerator" ? try(aws_route53_record.accelerator[0].fqdn, null) : try(aws_route53_record.customer_anycast[0].fqdn, null)
}
output "equinix_bgp_session_status" {
  value = { for name, session in equinix_metal_bgp_session.edge : name => session.status }
}
output "frr_candidate_config" {
  description = "Candidate FRR config only; review and install through router change control."
  value       = local.frr_config
}
