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
