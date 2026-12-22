# Infinity Factory release gates

A release is production eligible only when every required gate has recorded evidence against the exact candidate commit.

| Gate | Required evidence | Current state |
|---|---|---|
| Rust runtime | Linux + Windows workspace tests, Clippy, replay/crash tests | Pending clean candidate run |
| Edge protocol | Strict TypeScript, protocol + Merkle + fanout tests | Pending clean candidate run |
| Worker bundle | Wrangler dry-run bundle succeeds | Pending clean candidate run |
| OPA | Rego format and unit tests | Passed in earlier run; rerun required after policy digest gate |
| Nix | Pinned nixpkgs flake lock, source-bundle build | Pending after source-path correction |
| npm | Generated lock committed; npm ci; dependency audit | Lock candidate artifact pending |
| Provenance | Signed SLSA/Sigstore attestation bound to exact source and artifact digest | Not implemented |
| Image admission | Immutable image digest + keyless signature verification | Policy added; no signed image artifact yet |
| Replication | Peer transport, bounded anti-entropy, partition/rejoin tests | Not implemented |
| Transparency | Retained global Merkle log, external checkpoint witness, proof verification | Only per-request/per-key batch proofs implemented |
| Key lifecycle | Rotation, revocation, compromise recovery, historical verification | Not implemented |
| Operations | Rate limits, SLO dashboards, alerting, backup/restore, incident runbooks | Not implemented |
| Legal/domain | Operator authorization, ccTLD delegation, data residency and privacy approval | Not started |
| Deployment | Authorized Cloudflare account, secrets, staged rollout and rollback | Not deployed |

## Rollout sequence

1. Local deterministic tests and two independent clean builds.
2. Staging Worker with generated test keys and synthetic data only.
3. Multi-region test nodes with partition/rejoin and anti-entropy measurements.
4. Security review and operational restore drill.
5. Signed immutable release artifact and verified admission policy.
6. One operator-approved domain pilot, then expand cohort only after SLO review.

All pilot domains remain disabled until the relevant gate owners approve.
