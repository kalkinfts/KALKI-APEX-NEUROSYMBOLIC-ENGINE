# SKEDRP First Sovereign Node — implementation boundary

Status: **first local node bootstrap implemented; kernel enforcement and production deployment remain gated**.

## What is implemented in this branch

- `kalki-mesh::SovereignLedger`: append-only, sequence-checked state-transition ledger using redb transactions.
- Each accepted transition requires an injected proof verifier, a configured trusted signer set, and at least three distinct Ed25519 approvals (or a higher configured threshold).
- The signed statement binds sequence, previous root, next state root, verification-key digest, public-input digest, and proof digest.
- The record hash becomes the next ledger root. Recovery verifies sequence continuity and previous-root links.
- `kalki-sovereign-node`: local `init`, `head`, and `verify` commands for bootstrapping and auditing the ledger.
- Tests cover quorum acceptance, invalid proof rejection, restart recovery, and chain validation.

## Build and run

From `digital-megaknowledge/`:

```sh
cargo test -p kalki-mesh
cargo build -p kalki-sovereign-node --release
./target/release/kalki-sovereign-node init ./data/sovereign.redb
./target/release/kalki-sovereign-node verify ./data/sovereign.redb
./target/release/kalki-sovereign-node head ./data/sovereign.redb
```

On Windows, use `target\\release\\kalki-sovereign-node.exe`.

## Current verification scope

- The Wasmtime runner in `kalki-sandbox` is **Level 0 process/runtime isolation** with fuel and memory limits. It is not a container, micro-VM, hardware enclave, or protection against all side channels. No network or filesystem imports are currently provided to the guest module by this runner.
- The ledger checks a caller-provided `TransitionProofVerifier` interface and binds proof bytes/digest and the public-input digest into the signed transition. The current test verifier accepts one fixed test byte string; it is not a production Lean 4 kernel or ZK verifier and does not prove semantic correctness of a skill.
- Ed25519 signatures authenticate configured keys over the transition statement. They do not prove the correctness or safety of the skill logic.
- Rejected-proof testing now asserts that the ledger head and verified chain remain unchanged. Process-kill/power-loss crash injection, measured rollback latency, and hardware-backed durability tests remain outstanding.

## Critical engineering corrections

1. **XDP is not a syscall hook.** XDP runs on the ingress packet path. It cannot intercept arbitrary `rename`, `execve`, or filesystem state swaps. Do not describe an XDP program as kernel enforcement for a local atomic state swap.
2. **Use an LSM boundary for local authorization.** A future BPF-LSM program (or a separately reviewed Linux Security Module) must gate the exact kernel operation used by the updater. cgroup BPF may add process/network restrictions. XDP remains a network ingress filter only.
3. **Keep expensive verification in the trusted control plane.** Lean/Z3 and general SNARK/STARK verification do not belong in the XDP fast path. The daemon verifies the proof and quorum, commits the durable ledger record, then presents a compact, short-lived, policy-bound authorization to the LSM gate. The kernel hook checks only bounded metadata and a revocable policy epoch.
4. **The kernel must not trust a user-supplied proof hash alone.** Bind authorization to the exact artifact digest, state root, operation, node identity, policy epoch, expiry, and ledger sequence. Restrict who can update the BPF maps and pin paths.
5. **Crash durability needs platform evidence.** redb transaction commit supplies the database's transactional persistence contract, but power-loss guarantees also depend on filesystem, block device, write-cache and flush semantics. The first node does not yet claim adversarial storage-corruption resistance or cross-device durability.
6. **A hash chain is tamper-evident, not self-authenticating.** The chain requires trusted checkpoints or independently replicated roots to detect a complete rollback/replacement of the database.
7. **A signer quorum is not BFT consensus.** Three distinct keys do not prove independent operators, geographic diversity, or Byzantine fault tolerance. Enrollment, revocation, quorum membership changes, and consensus remain separate work.

## Deployment gate

Do not expose this node to a public network or use it to authorize production state swaps until all of the following are implemented and tested:

- Production proof verifier with pinned verification-key digests and known-answer test vectors.
- Secure signer enrollment, key rotation, revocation, and hardware-backed key custody.
- Encrypted peer transport and authenticated peer discovery.
- Independent checkpoint replication and rollback detection.
- BPF-LSM enforcement for the exact updater syscall path, with privileged CI tests and fail-closed behavior.
- Filesystem/device crash-consistency testing, backup/restore drills, and corruption recovery.
- Service sandboxing, least-privilege systemd unit, audit logs, metrics, and incident runbooks.
- Hardware tests on the target Mauritian node and a verified domain/DNS/TLS configuration.

The current CLI is a local bootstrap and audit utility, not a network daemon, not a ZK verifier, and not a deployed national infrastructure service.
