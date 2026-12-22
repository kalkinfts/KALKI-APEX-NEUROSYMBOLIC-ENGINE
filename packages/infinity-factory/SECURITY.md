# Security and operational contract

- Writes require Ed25519 signatures from node IDs explicitly mapped in the `TRUSTED_NODE_KEYS` Worker secret.
- Private keys are generated and held by each node operator; they must never be stored in this repository or Worker vars.
- `01101983` is a protocol namespace/version marker, not a secret, credential, authorization grant, or cryptographic identity.
- The current HLC LWW register is deterministic but does not prevent a malicious trusted signer from issuing a far-future clock. Production onboarding must enforce per-node clock-skew bounds and key revocation.
- Durable Object transactions make each one-key merge batch atomic and event-ID deduplicated. Multi-key batches are rejected.
- Current service has no peer anti-entropy, signed checkpoint proofs, historical key-revocation log, rate-limit binding, or restore drill.
- Before internet exposure: enforce request authentication/rate limits at the edge, define data minimization and residency, enable logs/metrics without payload leakage, test backup/restore, rotate keys, and review the Worker trust configuration.
- Do not point real country domains at this service until the relevant domain operator has authorized DNS changes and operational ownership.
