# Hardware signing and three-node harness

## Signer integration
`signer::Ed25519Signer` is the common boundary for envelope and governor signing.
`Pkcs11Signer` requires a provider implementation of `Pkcs11Ed25519Session`; the
implementation must use a non-exportable Ed25519 object and the token's EdDSA mechanism.
`CloudKmsSigner` requires a provider implementation of `CloudKmsEd25519Client` and
rejects key versions whose reported algorithm is not exactly `ED25519`. Many managed
KMS products do not offer Ed25519; RSA/ECDSA keys cannot be substituted into this protocol.
Both adapters verify the returned signature locally before releasing it.

This commit provides provider contracts and tested adapter policy, not a vendor-specific
PKCS#11 module or cloud KMS REST client. Credentials, session pinning, key rotation,
provider error mapping and operational HSM tests remain vendor integration work.

## TPM 2.0 / SEV-SNP
`attestation::AttestationPolicy` binds vendor-verified quote report_data to a domain-separated
hash of the exact leaf signing payload, then enforces nonce equality, quote size, freshness,
measurement allowlisting and debug-mode rejection. Implement `HardwareQuoteVerifier` with
a TPM2 AK quote verifier or AMD SEV-SNP verifier. For SEV-SNP, that backend must validate
the report signature and VCEK/VLEK chain, TCB and revocation policy. For TPM2 it must validate
the AK chain, quote signature, PCR selection/digests and nonce.

No fake verifier is shipped as a production backend. Unit tests use a clearly named fake
to test policy binding only. Until a vendor verifier is installed and its trust roots and
measurement allowlist are provisioned, hardware attestation is unavailable and must fail closed.

## Three-node Docker harness
Copy `.env.cluster.example` to `.env.cluster`, provision a unique certificate/key pair for
each node under `cluster-pki/node-{a,b,c}/`, and set the SHA-256 fingerprint allowlist to
the other peers. Start with:

```sh
docker compose -f docker-compose.cluster.yml up --build -d
```

The compose file starts three isolated WAL volumes and three TLS/QUIC listeners. The
`cluster-partition.sh isolate node-b` / `heal node-b` commands disconnect/reconnect a
container to the compose bridge network for deterministic partition exercises.

Important limitation: the current `sync::WalSyncService` is explicitly an untrusted
staging endpoint, and `main.rs` does not yet run an outbound peer dial/reconciliation
scheduler. Therefore this harness exercises three independently running mTLS nodes and
network isolation, not automatic three-way replication or consensus. Do not interpret
container health or a successful TLS handshake as peer state convergence.
