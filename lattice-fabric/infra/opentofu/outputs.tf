output "global_accelerator_dns_name" {
  value = aws_globalaccelerator_accelerator.kalki.dns_name
}

output "global_accelerator_ip_sets" {
  value = aws_globalaccelerator_accelerator.kalki.ip_sets
}

output "cloudflare_record" {
  value = cloudflare_record.accelerator.hostname
}

output "route53_record_fqdn" {
  value = aws_route53_record.accelerator.fqdn
}

output "frr_candidate_config" {
  description = "Candidate FRR config only; review and install through router change control."
  value       = local.frr_config
}
