# KALKI Payment Intake / Proof-Carrying Outbox (v0)

## Status

This is a non-custodial, non-settling engineering foundation. It validates a fixed-point
payment-intent domain object, creates a deterministic policy-bound digest, and defines
a fail-closed outbox state machine. It does **not** connect to Postfix, Redis, a bank,
Stripe Treasury, an HSM, or a live payment rail. Do not route real funds through it.

## Repository integration

- Rust crate: `crates/kalki-payment-core`
- PostgreSQL migration: `payment-rail/migrations/0001_payment_outbox.sql`
- Shared workspace: `Cargo.toml`

Run from `digital-megaknowledge/`:

```sh
cargo test -p kalki-payment-core
cargo clippy -p kalki-payment-core --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Trust boundaries

1. Postfix/OpenDKIM/OpenDMARC must authenticate messages at the receiving MTA.
   A sender-supplied `Authentication-Results` header is untrusted and must be removed
   or overwritten by the trusted MTA before any local consumer reads it.
2. The milter adapter may only persist bounded, immutable intake records. It must not
   call Z3, Lean, an HSM, a bank, Stripe, or a remote service synchronously in EOM.
3. The outbox worker must verify the canonical IR hash, policy hash, expiry, proof
   artifact, signer identity, signer threshold and revocation status before it can
   claim a row for dispatch.
4. Velocity limits and multi-party approvals must be checked under the same serializable
   database transaction that reserves the spend. Use row locks and a unique nonce key.
5. Provider calls happen outside the DB transaction after a durable DISPATCHING state
   and stable idempotency key have been committed. Timeouts become
   UNKNOWN_NEEDS_RECONCILIATION, not automatic rollback or blind retry.
6. Settlement confirmation is reconciled from authenticated provider/bank statements.
   A bank transfer cannot be undone by deleting an outbox row.

## Policy jurisdiction

The initial example country codes (MU 480, FR 250, DE 276, SG 702, GB 826) are
configuration fixtures only, not a legal allowlist or a claim of regulatory approval.
No default VAT/WHT rate, tax split, transaction cap, licensing status, or escrow
treatment is asserted. Mauritius FSC/MRA and any destination-country requirements
must be supplied as versioned policy data after review by qualified local counsel,
the regulated institution and the actual payment provider.

## Cryptographic envelope

The Rust core emits a versioned canonical byte encoding and BLAKE3 digest bound to
the policy hash. This is an application commitment, not a DKIM signature, Lean proof,
bank certificate, or regulatory attestation. A later signer adapter must sign a
domain-separated artifact containing at least: schema version, canonical IR digest,
policy artifact digest, proof artifact digest, expiry, nonce, key ID and algorithm ID.

PKCS#11 integration is intentionally not wired here. Production key operations require
an approved HSM, a tested provider/module, key ceremony, rotation/revocation, audit
logging, backup/recovery controls, and independent security review. Do not use a
hard-coded or process-memory production signing key.

## SMTP deployment boundary

Do not expose the milter socket publicly. Use a dedicated Postfix chroot-visible Unix
socket, restrictive group ownership, explicit milter timeouts and bounded message size.
Use `milter_default_action=tempfail` for fail-closed intake where the service is
mandatory. The milter must only acknowledge after the immutable intake transaction
has committed. It must not wait for formal verification or bank settlement.

## ISO 20022 boundary

pain.001 is a customer credit-transfer initiation message, not proof of settlement or
a statutory escrow primitive. A bank-specific implementation must validate against the
bank's exact message usage guideline and supported version. pacs.008/camt status and
cancellation messages have distinct roles. Never put private signing material or
assume a clearing house validates a custom X-KALKI header. Carry proof references in
bank-permitted remittance/addenda fields only where the bank explicitly supports them.

## Release gates

- Rust tests, Clippy and formatting green on Linux and Windows.
- PostgreSQL migration tests, uniqueness/replay race tests, serializable spend-reservation
  tests, crash recovery and reconciliation tests.
- Receiving-MTA DKIM/DMARC integration tests including forged Authentication-Results.
- Lean kernel build and theorem tests; independent proof replay against exact canonical IR.
- HSM PKCS#11 integration tests with a test token and key rotation/revocation.
- ISO 20022 schema and bank usage-guideline validation using provider sandbox.
- Threat model, penetration test, privacy review, data retention and legal/regulatory
  sign-off before any live-funds feature is enabled.


## Stateful Proof-Carrying Envelopes (PCSE) prototype

The next layer is staged separately from the original v0 core:

- `migrations/0002_stateful_velocity.sql` adds per-entity policy rows and timestamped
  velocity reservations. The reservation function locks the entity policy row, checks
  the exact preceding 24-hour sum, enforces monotonic nonce progression, applies the
  projected-volume approval threshold, and records the reservation in the same
  transaction.
- `lean/KalkiStatefulKernel.lean` expresses the same state snapshot and admission
  invariant using Lean `Nat` arithmetic. Its theorem proves the executable decision
  procedure implies the stated proposition for that supplied snapshot.
- `verification/pcse_bounded_model.py` searches bounded sequences for policy
  counterexamples. An UNSAT result applies only to its configured sequence bound and
  assumptions; it is not an unbounded proof of the service or database.
- `verification/stateful_velocity_test.sql` exercises threshold crossing, replay /
  nonce rejection, and expiry of a reservation outside the rolling window.

### Important integration boundary

The database reservation function is the serialization authority. The Lean kernel
receives a snapshot computed while the database lock is held; it does not itself prove
that PostgreSQL returned a truthful or current snapshot. The Rust intake adapter must
call the reservation function and insert the outbox row in the same transaction.
That adapter is not implemented by this migration.

No raw Lean C ABI is enabled in this change. In particular, no Rust code may construct
Lean heap objects by guessing constructor tags, scalar offsets, or ownership rules.
A future FFI must be generated from a version-pinned Lean build, expose narrow wrapper
functions using generated declarations, validate the loaded library build identity,
and test allocation/refcount behavior under sanitizers before use.

The rolling threshold in this prototype applies to the transaction whose projected
rolling total reaches the configured threshold. It does not retroactively add approvals
to earlier transactions. A regulated policy may instead require a pending aggregate
batch / hold-and-release protocol; that requires separate product and legal policy
decisions and must not be implied by this prototype.


## Stateful Rust admission adapter

`crates/kalki-payment-core/src/stateful_admission.rs` adds a SQLx transaction
adapter. It locks the entity policy row, obtains one database timestamp after the
lock, computes the rolling 24-hour snapshot at that exact timestamp, evaluates an
injected stateful kernel, verifies unique Ed25519 approvals against configured
trusted keys, rechecks the threshold in SQL, signs a canonical admission receipt,
and inserts the receipt and outbox row before committing the same transaction.

The matching `0004_pcse_snapshot_timestamp.sql` migration binds the reservation
function to the exact timestamp used for the kernel snapshot and rejects stale
timestamps. The receipt stores signer identities and signature bytes so an
independent verifier can re-check the approvals.

The PostgreSQL race regression runs two same-entity admissions concurrently and
then verifies that the cumulative threshold requires two distinct valid keys.
Its test kernel and receipt signer are test doubles only. The production Lean
C-shim, trusted-key provisioning/rotation, PKCS#11 signer, Milter/DKIM/DMARC
ingress, and attestation verifier remain separate release gates. No live settlement
state is enabled; the adapter inserts only VERIFIED or CANARY_SHADOW outbox rows.
