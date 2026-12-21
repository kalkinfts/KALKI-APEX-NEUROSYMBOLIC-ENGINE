# Multi-provider DNS and Anycast edge

This module provisions AWS Global Accelerator (provider-assigned static Anycast IPv4), one HTTPS health-checked endpoint group pointing at an existing ALB/NLB, and matching CNAME records in existing Cloudflare and Route 53 zones. It also renders a candidate FRR BGP config for a separately operated anycast router.

AWS Global Accelerator Anycast is not the same as announcing your own RIR prefix from your own ASN. The FRR output is a candidate only; it is not installed or activated. Your own BGP announcement requires RIR allocation, ROA/RPKI, upstream LOA/authorization, peer configuration, and router validation.

Credentials use the AWS credential chain and `CLOUDFLARE_API_TOKEN`. Never commit secrets. Supply an untracked local tfvars file with existing endpoint ARN, DNS zone IDs, non-apex hostname, endpoint region, registered ASN, peer details, and prefixes allocated to your organization.

```sh
cd lattice-fabric/infra/opentofu
tofu init
tofu fmt -check -recursive
tofu validate
tofu plan -out=kalki-edge.plan
tofu show kalki-edge.plan
```

Apply only after reviewing the plan. AWS Global Accelerator is billable; do not apply in a no-spend environment.

The Cloudflare and Route 53 records publish the same hostname and target. Both providers must be authoritative for the zone through correct registrar NS delegation, and both zones must contain consistent records. Creating records in two zones without delegating both nameserver sets does not create DNS redundancy.

The FRR template exports only explicitly supplied prefixes through an outbound prefix-list and route-map and denies all inbound BGP routes. The router therefore needs a separately provisioned, reviewed path for return traffic (for example, a static default route); this module does not configure it. It does not configure BGP MD5, RPKI cache, BFD, or router deployment. Verify prefix ownership, upstream minimum prefix lengths, ROA origin ASN, and peer authorization before announcing. Use out-of-band router access and a maintenance window.

This is one AWS Global Accelerator endpoint group plus dual-provider DNS publication, not an active-active multi-cloud origin fabric. Multi-cloud failover requires independently healthy endpoints, provider-specific health checks, traffic policy, TTL/negative-cache planning, and failure drills. DNS publication across two providers is not atomic; monitor drift and reconcile partial applies.
