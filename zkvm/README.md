# zkVM proof backend boundary

This is the integration boundary for a real SP1 or RISC Zero guest, host prover,
recursive aggregation program, and browser-verifiable proof.

## Current state

The repository defines canonical repository commitments and a fail-closed
transition envelope. It does NOT yet contain an SP1/RISC Zero guest, host
prover, recursive aggregation circuit, production verifying key, or browser
Groth16/STARK verifier. Test doubles are not cryptographic proofs.

## Required production pipeline

1. Snapshot tracked files using the canonical path ordering and commitment format.
2. Execute a versioned invariant program in the selected zkVM. Recompute the root
   from the complete witness and bind the invariant-set digest.
3. Emit a public journal with previous/new roots, invariant hash, guest program
   ID, protocol version, and verifier-key digest.
4. Verify the base proof, then aggregate only proofs sharing protocol, program,
   invariant set, and key epoch.
5. Publish proof envelope and content-addressed blobs. Peers verify before fetch.
6. Browser clients pin the official verifier key digest and reject unknown epochs.

## Soundness rules

- A Merkle root commits to bytes; it does not prove tests passed.
- A zk proof proves only the guest program's computation, not that its invariants
  capture every desired property or that external CI is honest.
- Recursive aggregation reduces history verification work; it does not make all
  proof verification mathematically constant-time.
- A private PR proof must bind hidden patch commitment, base root, invariant-set
  hash, guest ID, and public result. Arbitrary CI is not proved unless its full
  relevant computation and inputs are inside the guest.
- Never publish source blobs, secrets, witness data, debug traces, or private
  paths in the public journal. Metadata and repeated queries may still leak.
- Key rotation, revocation, guest upgrades, and rollback are protocol concerns.

SP1 and RISC Zero are alternative backends, not interchangeable wire formats.
Implement each behind a versioned adapter and pin an upstream release only after
CI validates the exact verifier and guest APIs.
