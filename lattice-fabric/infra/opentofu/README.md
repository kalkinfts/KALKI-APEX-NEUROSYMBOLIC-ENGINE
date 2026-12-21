# Multi-repository DNS and Anycast edge

## Routing modes

- \`aws_global_accelerator\` (default): provisions AWS Global Accelerator with provider-assigned static Anycast IPv4, one HTTPS health-checked endpoint group pointing at an existing ALB/NLB, and CNAME records in Cloudflare and Route 53.
- \`customer_anycast\`: publishes an operator-owned IPv4 Anycast VIP as A records in both DNS providers. The VIP must be contained in one of \`advertised_prefixes\`. This mode does not create AWS Global Accelerator resources.

Set \`dns_records\` as a map keyed by repository or service identifier. Each entry supplies its non-apex hostname and the Cloudflare and Route 53 zone IDs. This lets all repository domains converge on the same selected edge target without hardcoding domains in the module.

## BGP boundary

AWS Global Accelerator Anycast is not the same as announcing your own RIR prefix from your own ASN. The FRR output is a candidate only; it is not installed or activated. Customer-owned BGP announcement requires RIR allocation, valid ROA/RPKI, upstream LOA/authorization, peer configuration, and a tested router. The FRR template exports only explicitly supplied prefixes and denies inbound routes; the router needs a separately provisioned, reviewed return path.

Equinix Metal BGP sessions are not provisioned by this root module. The provider install failed OpenTofu signature validation for equinix/equinix v4.16.1 (unknown signing issuer), so the dependency was removed rather than disabling signature checks. If Equinix Metal is selected, create sessions through its approved control plane and validate FRR/BIRD separately. Reintroduce provider automation only after the signing key is trusted and CI init/validate pass.

The module does not configure BGP MD5, RPKI cache, BFD, router deployment, route propagation, or prefix ownership. Verify every prefix and ASN with your RIR and upstream before announcing. Use out-of-band router access and a maintenance window.

## DNS boundary

Records are published to both providers, but DNS updates are not an atomic transaction. Both providers must be authoritative through correct registrar NS delegation. Creating records in two zones without delegating both nameserver sets does not create DNS redundancy. Monitor drift and reconcile partial applies.

This is dual-provider DNS publication, not an active-active multi-cloud origin fabric. AWS Global Accelerator targets supported AWS endpoints. Customer Anycast requires the same operator-owned prefix to be announced from authorized edge routers in each participating location/provider.

## Credentials and commands

Credentials use the AWS credential chain and \`CLOUDFLARE_API_TOKEN\`. Never commit secrets. Create an untracked \`terraform.tfvars\` containing:
- \`routing_mode\`
- \`dns_records\` map entries for each repository/service hostname and both zone IDs
- existing \`endpoint_arn\` and \`endpoint_region\` for AWS mode
- registered local ASN, peer ASN/IP, router ID, and only prefixes allocated to your organization for customer Anycast

\`\`\`sh
cd lattice-fabric/infra/opentofu
tofu init
tofu fmt -check -recursive
tofu validate
tofu plan -out=kalki-edge.plan
tofu show kalki-edge.plan
\`\`\`

Apply only after reviewing the plan and validating the DNS/BGP change. AWS Global Accelerator, Equinix Metal devices, IP blocks, and network transit can incur charges. Do not apply in a no-spend environment.
