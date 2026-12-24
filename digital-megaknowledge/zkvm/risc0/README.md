# KALKI APEX RISC Zero proving pipeline

Isolated workspace so heavyweight RISC Zero guest/prover dependencies do not affect the ordinary Rust CI workspace.

## Components

- `core/`: bounded serializable batch types.
- `methods/guest/`: deterministic RISC-V guest. It checks the epoch and transition version, sorts and de-duplicates each source's sequence stream, uses checked fixed-point accumulation, and commits a public journal.
- `host/`: runs the guest, requests a Groth16 receipt, verifies it against the embedded guest ID, decodes the journal, and checks the expected public bindings.

## Build prerequisites

Install the RISC Zero Rust and C++ toolchains using the official `rzup` setup instructions. For local Groth16 compression, install the required component with `rzup install risc0-groth16` (RISC Zero documents this component as a prerequisite). The STARK-to-SNARK proving path may require an x86-64 host; use a dedicated prover host if the deployment target is ARM/mobile. The isolated workspace is intentionally excluded from the main CI workspace because normal CI runners may not have those toolchains or proving assets.

From this directory:

```bash
cargo check --workspace
cargo test --workspace
```

Real proof generation is invoked through `kalki_zkvm_host::prove_batch`. Do not set `RISC0_DEV_MODE=1` for security validation: dev-mode receipts are not cryptographic proofs.

## Security boundary

The guest proves deterministic batch processing for the exact guest image. The guest journal also binds chain ID, validator-set hash, block height and proposal nonce. The host computes SHA3-256 over the exact journal bytes as `public_inputs_hash`. The host must compare the verified journal with the proposal's chain/epoch/set, height/nonce, previous root, input digest and transition version. Consensus independently decides ordering/finality. A zkVM receipt proves execution of the guest; it does not prove that the input data was truthful, that the proposer was authorized, or that BFT committed the batch.

This is a first host/guest integration draft. The generated method constants, toolchain compatibility and real Groth16 proving path must be confirmed by the isolated build before claiming the pipeline passes.
