# Hardware signing and three-node mesh

## Signing boundary
The Ed25519 signer contract supports non-exporting PKCS#11 and remote Cloud KMS adapters.
The runtime does not silently create an ephemeral production key. Until a concrete
vendor SDK/session adapter is installed, leave FABRIC_SIGNER_BACKEND=disabled; selecting
pkcs11 or cloud-kms fails startup. Cloud KMS must expose Ed25519; RSA/ECDSA substitution
is prohibited. Provider credentials and HSM hardware tests remain deployment-specific.

## TPM 2.0 / AMD SEV-SNP
The runtime strictly parses TPM2 TPMS_ATTEST quote bodies (magic, quote type, nonce,
clock, PCR selection and digest framing) and AMD SEV-SNP reports through the sev-snp
ABI parser. Both parsers reject malformed framing. Parsing does not authenticate
evidence: HardwareQuoteVerifier must validate the TPM AK signature/chain and PCR
digest, or the SNP ECDSA signature, VCEK/VLEK chain, reported TCB and revocation state.
The policy additionally binds report_data to the exact domain-separated leaf payload,
checks nonce/freshness, allowlists measurements and rejects debug mode.

## Outbound peer mesh
Configure FABRIC_PEERS as semicolon-separated address|server_name|sha256_pin entries.
The scheduler maintains one retry loop per peer, validates CA trust plus the pinned
leaf certificate, uses ALPN 01101983, polls summaries every five seconds and applies
capped exponential retry backoff. A summary mismatch is reported, not auto-repaired:
the present WalSyncService stores received batches in an untrusted quarantine partition.
No state is admitted or consensus convergence claimed until a signed-envelope verifier,
causal dependency validator and durable admission path are connected.

## Three-node Docker harness
Provision a unique certificate/key pair for each node under cluster-pki/node-{a,b,c}/,
and pin the other peers' leaf certificate SHA-256 fingerprints. Start with:

```sh
docker compose -f docker-compose.cluster.yml up --build -d
```

Use cluster-partition.sh isolate node-b and cluster-partition.sh heal node-b for
repeatable network partition exercises. Container health and successful TLS handshakes
are not evidence of replicated state convergence.
