# ZK scope: honest first circuit

The Halo2 crate in this prototype constrains a single bounded i32.add-style arithmetic relation and checks that the public output equals the witness sum in the circuit field. Its tests include a valid output and a deliberately incorrect public output.

This is a circuit smoke test, not a proof of arbitrary WebAssembly execution:
- It does not decode Wasm binary opcodes.
- It does not model the full i32 wraparound relation with bit-decomposition constraints; the current circuit is field arithmetic with 32-bit witness masking and therefore must not be treated as a complete Wasm semantics proof.
- It does not constrain program counters, control flow, linear memory, imports, fuel, or host calls.
- It does not prove a Merkle trace path or validate a TEE quote.
- MockProver is a circuit constraint test, not a production proof system setup, verifier key ceremony, or on-chain verifier.

Next gate: add bit-range constraints for operands and output, constrain modular 2^32 addition including carry, then add opcode decoding and state-transition constraints for a deliberately small Wasm profile. Bind module/input/output hashes and runtime version as public inputs only after the trace encoding is frozen.
