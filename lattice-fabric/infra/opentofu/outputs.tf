output "global_accelerator_dns_name" {
  value = try(aws_globalaccelerator_accelerator.kalki[0].dns_name, null)
}

output "global_accelerator_ip_sets" {
  value = try(aws_globalaccelerator_accelerator.kalki[0].ip_sets, [])
}

output "cloudflare_records" {
  value = var.routing_mode == "aws_global_accelerator" ? {
    for key, record in cloudflare_record.accelerator : key => record.hostname
    } : {
    for key, record in cloudflare_record.customer_anycast : key => record.hostname
  }
}

output "route53_records" {
  value = var.routing_mode == "aws_global_accelerator" ? {
    for key, record in aws_route53_record.accelerator : key => record.fqdn
    } : {
    for key, record in aws_route53_record.customer_anycast : key => record.fqdn
  }
}

output "frr_candidate_config" {
  description = "Candidate FRR config only; review and install through router change control."
  value       = local.frr_config
}
