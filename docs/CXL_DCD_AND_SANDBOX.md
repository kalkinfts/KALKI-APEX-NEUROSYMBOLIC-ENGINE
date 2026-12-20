# CXL DCD, PyO3, and sandbox integration boundary

## What this increment provides

- A PyO3 extension built with maturin, exposing the existing fuel-metered Wasmtime executor as `apex_spec.aether_forge.aether_core`.
- A deterministic software DCD extent allocator with exclusive host leases, generation counters, stale-lease rejection, and atomic capacity failure.
- A fail-closed Wasm policy gate: modules with host imports are rejected; the required `converge` function and exported `memory` are checked before instantiation.
- Python integration tests for native execution and DCD lease semantics.

## What it does not claim

The extent allocator is a model, not a physical CXL Dynamic Capacity Device driver. Physical DCD requires platform firmware, CXL host bridge/device support, kernel Cxl core support, region/decoder configuration, and a real management backend (for example libcxl/ndctl integration). A software lease does not make memory visible to another host and does not establish coherence or durability.

The Wasm gate is not a Tree-sitter AST merger, proof of source-level determinism, SGX/TDX enclave, or eBPF LSM enforcement. It checks the binary module boundary and executes with Wasmtime fuel and memory limits. The current Wasmtime profile has no host imports, WASI, clocks, random sources, filesystem, or network capability. This narrows nondeterminism; it is not a formal cross-architecture determinism proof.

An eBPF hook is not included in this increment. eBPF can enforce or audit kernel events around a workload, but it does not safely execute an AST. A future eBPF component must be separately verified, loaded with least privilege, and tested on a supported Linux kernel. Do not treat a userspace policy check as kernel-enforced isolation.

## Build

Install Rust stable, Python 3.11+, and a C/C++ toolchain, then:

```bash
python -m pip install -e '.[dev]'
python -m pip install maturin
maturin develop --manifest-path crates/aether-core/Cargo.toml
pytest -q
```

For a wheel:

```bash
maturin build --release --manifest-path crates/aether-core/Cargo.toml
```

The extension is optional for ordinary source-only Python use. Native integration tests skip when the extension is not built; CI builds it explicitly.

## Physical hardware roadmap

1. Add a libcxl/ndctl-backed DCD adapter behind a capability interface.
2. Validate DCD extent add/remove and failure recovery on a real CXL 3.0 platform.
3. Add DCAP quote verification against Intel's current SDK headers and verifier API; bind exact ABI types and enforce product, TCB, collateral, and policy checks.
4. Add MPK only on CPUs with OSPKE and a tested kernel; handle per-thread PKRU state and signal/fault behavior.
5. Register memory with libibverbs only after verifying the specific DAX mapping is DMA-registrable by the selected HCA and platform. Do not assume CXL memory is peer-DMA capable.
6. Add authenticated peer identity, key rotation, memory-region bounds, QP state transitions, completion handling, and explicit revocation before remote writes.
7. Run adversarial and fault-injection tests before enabling multi-host allocation.

Never expose raw remote addresses/rkeys until attestation and authorization have both succeeded. A quote is evidence about a measured platform state, not by itself an application authorization policy.
