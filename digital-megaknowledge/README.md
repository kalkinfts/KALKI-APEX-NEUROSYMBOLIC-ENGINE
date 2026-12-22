# KALKI Digital Megaknowledge — v0.1 engineering slice

This is an isolated Rust workspace under the APEX repository. It ingests Markdown code fences into deterministic knowledge records, generates a minimal WIT description, stores serialized artifacts in a BLAKE3-addressed redb table, verifies stored content on reads, and can execute a core Wasm module with Wasmtime fuel and linear-memory limits.

## Build and test

```bash
cd digital-megaknowledge
cargo test --workspace
cargo run -p kalki -- --help
cargo run -p kalki -- ingest ./lesson.md --db ./kalki.redb
```

## CLI

- `kalki ingest FILE.md`: extract fenced code blocks and persist content-addressed records.
- `kalki verify HASH`: verify the record hash and execute an attached core Wasm module under configured limits. Source-only records fail closed.
- `kalki graph-sync export HASH FILE` / `import FILE`: transfer a verified serialized artifact bundle offline.

## Security and correctness boundaries

- The database callback reads from redb's value guard while the read transaction is alive. This avoids an application-level copy during resolution; it is not a claim of zero-copy Wasm execution or zero-copy storage on every platform.
- The runtime currently accepts core Wasm modules with no imports. It does not yet instantiate WASI 0.2 components or expose WASI HTTP.
- The URI policy is a strict origin/path authorization primitive only. It does not open sockets, proxy HTTP/2 streams, resolve DNS safely, block private-address rebinding, or enforce a network sandbox. Do not treat it as a production network boundary.
- Wasmtime's linear-memory limiter and fuel metering bound configured Wasm resources; they do not impose a hard cap on the host process's total RAM or wall-clock time.
- The parser extracts code blocks and heading context. It does not prove tutorial code compiles, infer trustworthy API contracts, or synthesize executable Wasm from arbitrary source code.
- Offline bundle import/export is implemented. P2P, IPFS, signature trust roots, source-repository synchronization, deduplication across remote peers, and BLAKE3 Merkle proofs are not implemented yet.
- The current WIT output is a deterministic interface description, not a complete component build pipeline. Capability imports are deliberately absent until a real host-side policy-enforced interface is implemented.

## Release gate

A green unit-test job validates only the behaviors covered by those tests. Release requires full CI, dependency/security review, fuzzing of untrusted Markdown and bundle inputs, component-model/WASI integration tests, network-policy enforcement tests, resource benchmarks on low-RAM hardware, and a reproducible artifact comparison.

## Proof-Carrying Hot-Swapping (PCHS) — first executable slice

The `kalki-pchs` crate adds:
- A checked field-offset migration lens that builds a staged target-memory image, validates bounds and overlap, hashes the plan, and records a rollback snapshot. Rollback is refused if the target image drifted. The snapshot intentionally costs memory; this is not zero-copy migration.
- A restricted SMT-LIB generator for a small mathematical-integer SSA obligation (variables, constants, add/subtract/multiply, comparisons, conjunction and negation). `Z3Runner` invokes the Z3 CLI without a shell and enforces a process timeout. The negated postcondition must return `unsat`.
- An Apalache CLI adapter that runs the checked-in TLA+ mutation model with a bounded exploration length and accepts only an explicit no-counterexample result.
- A typed candidate gate that binds old/new artifact hashes and migration-plan hash to verifier transcript digests, plus an Arc/RwLock runtime router. Existing readers keep the old runtime alive while new readers see the activated runtime.

Example verifier executables are supplied by the operator:
`Z3Runner::new("z3", Duration::from_secs(10))` and
`ApalacheRunner::new("apalache-mc", Duration::from_secs(120), 12)`.
The host must install and pin these tools. CI compiles and unit-tests the integration primitives; it does not claim that Z3 or Apalache are installed in the hosted runner.

### Proof boundary — do not overstate it

- This release does **not** parse rustc MIR. The SSA AST is an explicitly constructed, restricted mathematical-integer model. It does not prove Rust ownership, borrow checking, pointer provenance, aliasing, loops, panic paths, integer overflow, compiler lowering, or arbitrary source-code equivalence.
- The TLA+ model proves the abstract three-node prepare/commit/reset protocol under the modeled transitions. It does not prove a real database, network, deployment controller, or arbitrary schema migration linearizable.
- The evidence digests bind artifacts, the restricted SMT obligation, the TLA+ model, and the migration plan. They are not a kernel-checked proof certificate or signed remote attestation.
- The router publishes an Arc under a write lock. This is a safe in-process routing primitive, not a lock-free pointer swap, a Wasmtime instance swap, a sub-millisecond SLA, or a distributed zero-downtime guarantee.
- The migration receipt retains a full old-memory snapshot for exact rollback. A production implementation must account for this additional memory and encrypt/protect persisted snapshots where appropriate.

### Next release gates

1. Add a version-pinned rustc MIR frontend that rejects unsupported MIR constructs and lowers only a proven subset into the typed SSA AST.
2. Add explicit bit-vector semantics and overflow/panic obligations for each supported Rust integer type.
3. Add heap/ownership/alias models or fail closed on pointer and reference operations.
4. Bind TLA+ model parameters to the actual rollout manifest and migration plan, then run Apalache in CI with pinned tool versions.
5. Add Wasmtime Store/Memory integration tests, quiescence, active-call draining, resource limits, migration staging, and rollback under concurrent readers.
6. Add signed, independently replayable proof artifacts before production hot-swap.

Run the restricted proof-gate demonstration after installing the verifier CLIs:

```bash
cargo run -p kalki -- pchs-demo-verify \
  --z3 z3 --apalache apalache-mc \
  --z3-timeout-secs 10 --apalache-timeout-secs 120 --model-length 12
```

The command proves a sample balance-transfer postcondition over mathematical integers and checks the abstract rollout TLA+ model. It is a verifier wiring test, not a proof of arbitrary generated code.

## Payment intake / proof-carrying outbox

The non-custodial payment-intake foundation is in [payment-rail/README.md](payment-rail/README.md).
It contains the fixed-point Rust domain core, Lean 4 policy model, Z3 counterexample harness,
PostgreSQL outbox migration, Postfix integration templates, PKCS#11 signing contract and
offline pain.001.001.09 preview serializer.

This is not a live payment product. The Milter daemon, receiving-MTA authentication adapter,
Lean C-FFI bridge, PKCS#11 client, provider-specific schema validation and bank/Stripe worker
remain separate implementation and approval gates. No live funds are accessed.


## DNS-SSE multi-node sovereign architecture

See [DNS-SSE Multi-Node Architecture](docs/DNS_SSE_MULTINODE_ARCHITECTURE.md) for the KALKI / INFINITY CORE / UTOPIA3000 node topology, trust model, canonical envelopes, formal action gate, eBPF/XDP control-plane split, ZK verification boundary, low-RAM runtime roadmap, repository ownership, and acceptance gates.

Two bounded primitives are now in the workspace:

- `kalki-mesh`: Ed25519-signed peer hello, public-key-derived node identity, clock-skew validation, in-memory monotonic nonce fence, task/code/input/output/policy-bound signed compute receipts, and an injected `ProofVerifier` interface. No discovery, encrypted transport, durable replay store, consensus, or concrete ZK verifier is included.
- `kalki-edge-runtime`: Q15 fixed-point diagonal state-space recurrence with bounded dimension and saturating arithmetic. This is a telemetry/reference operator, not a Mamba-2/Jamba model or full neural inference engine.

Run their focused tests with:

```bash
cargo test -p kalki-mesh -p kalki-edge-runtime
```

Do not interpret a signed receipt as a zero-knowledge proof or the policy design as an installed kernel firewall. The architecture document defines the implementation and verification gates before those claims can be made.
