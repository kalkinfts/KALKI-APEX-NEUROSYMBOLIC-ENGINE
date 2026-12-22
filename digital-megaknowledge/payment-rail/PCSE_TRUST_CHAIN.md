# PCSE Trust Chain and FFI Release Contract

Status: design contract only. No Lean shared-library FFI, TPM/TEE quote verifier,
PKCS#11 signer, production receipt issuer, or settlement adapter is implemented.

## 1. Lean C ABI: fail closed, do not hand-build Lean objects

The earlier sketch is not an approved ABI. In particular, it must not assume:
- a Lean `Bool` is returned as a Rust `u8`;
- a C `uint64_t` can be cast to a Lean object pointer;
- a guessed constructor tag, scalar offset, or field order matches generated code;
- a string-to-Nat helper exists with the assumed name or ownership semantics;
- an exported Lean function can be called before the runtime/module initialization
  sequence emitted by the exact pinned Lean compiler.

Required implementation sequence:

1. Pin the Lean compiler and runtime version in `lean-toolchain` and the build image.
2. Compile the kernel and retain generated C, generated headers, linker map, and
   compiler version as build artifacts.
3. Write a narrow C shim against the generated declarations and the matching
   `lean/lean.h`. The shim accepts fixed-width byte arrays / decimal strings and
   performs all Lean object creation using runtime-supported constructors.
4. Keep Rust FFI opaque: Rust passes pointers only to shim-owned functions. It must
   never inspect or construct Lean heap layouts.
5. Use explicit ownership rules for every argument/result, including reference
   increments/decrements and runtime initialization / finalization.
6. Return a documented C status enum plus an opaque serialized decision record;
   do not infer a Lean Bool representation from the source-level type.
7. Test values at 0, 1, 2^63-1, 2^63, 2^64-1, 2^64, 2^127, and 2^128-1.
   The Rust side must reject out-of-domain values before serialization and preserve
   the full u128 decimal representation.
8. Run FFI tests with AddressSanitizer/UndefinedBehaviorSanitizer where supported,
   plus repeated-call, concurrent-call, allocation-failure, and shutdown tests.
9. At process boot, compare the loaded shared library measurement to the expected
   signed build manifest. A caller-supplied policy hash alone is not sufficient.

No FFI bridge is permitted to enter the payment admission path until every item is
implemented and independently reviewed.

## 2. Stateful admission order

The database policy row is the serialization point per entity. The required
transaction order is:

1. Begin a PostgreSQL transaction.
2. Lock the entity policy row with `SELECT ... FOR UPDATE`.
3. Compute the active reservation sum for the exact preceding 24 hours.
4. Construct a canonical state snapshot (rolling sum, last nonce, cap, threshold,
   approval requirements, policy digest).
5. Evaluate the state snapshot with the pinned Lean kernel.
6. Call `kalki_reserve_stateful_velocity` while retaining the same row lock. The
   function recomputes the rolling sum, rechecks nonce and signer threshold, and
   records the reservation.
7. Insert the outbox envelope, proof references, and state transition in the same
   transaction.
8. Commit. Any failure before commit rolls back both reservation and outbox row.

The Rust adapter that performs this sequence is not yet implemented. The SQL
function is a concurrency primitive, not proof that the application called Lean.

The signer count passed to SQL must be derived from distinct trusted signer IDs
whose signatures verify over the exact canonical envelope and policy digest.
The SQL function does not verify Ed25519 signatures itself. Execution is revoked
from PUBLIC; deployment must grant the function only to the isolated intake role.

## 3. Proof-Carrying Receipt (PCR) envelope

A receipt is a signed commitment to a decision, not a claim that the bank verified
the theorem. The canonical receipt payload must include:

- schema version and hash algorithm identifiers;
- transaction ID and idempotency key;
- canonical payment-envelope digest;
- prior ledger-state digest and next ledger-state digest;
- exact rolling-window start/end and projected volume;
- policy artifact digest and policy version;
- Lean kernel source/build digest, Lean compiler/runtime version, and loaded
  shared-library measurement;
- theorem / decision-procedure identifier and decision result;
- Z3 bounded-model harness version, bound, assumptions, and result (clearly
  labeled bounded evidence, not a theorem proof);
- unique signer key IDs and verified signature digests;
- database transaction / reservation identifier;
- monotonic receipt sequence, issuance time, expiry, and anti-replay nonce;
- TEE platform, quote format, firmware/security version, and attestation evidence
  reference.

The TEE quote's report-data field must bind the hash of the canonical receipt
payload. The quote verifier validates the platform certificate chain, measurement,
TCB status, freshness, and revocation state. The receipt signer then signs the
same canonical payload plus verified quote digest using a key protected by an
approved HSM or TEE-bound key policy.

A TPM quote binds selected PCR values and a nonce; it does not automatically prove
that the running Lean decision was correct. AMD SEV-SNP / Intel TDX evidence proves
a measured confidential-computing launch state under the platform's trust model;
it does not prove the application policy is lawful or the DB state is honest.
These claims must remain separate.

## 4. ISO 20022 boundary

pain.001.001.09 is a payment-initiation message format. It is not a universal
bank-accepted payload and does not prove settlement. A bank/provider adapter must
use the institution's exact message usage guideline, schema, currency exponent,
cut-off, routing, remittance limits, and sandbox certification. Proof digests may
only be placed in fields the receiving institution explicitly supports. The receipt
must be independently retrievable and verifiable outside the payment XML.

## 5. Release gates

No live settlement until:
- the generated Lean ABI bridge passes numeric-boundary and memory-safety tests;
- Rust, Lean, SQL, and the canonical receipt share one versioned schema;
- the SQL/Lean snapshot and reservation are proven to be in one DB transaction;
- a real TEE quote is verified against vendor trust roots and revocation data;
- the receipt signature is validated by an independent verifier;
- bank/provider pain.001 validation passes the actual institution sandbox;
- legal entity, licensing, AML/sanctions, data protection, tax, and jurisdictional
  controls are reviewed by qualified professionals and the regulated institution;
- independent security review and crash/replay/concurrency testing pass.

Until then, this repository remains a non-custodial intake and verification prototype.
