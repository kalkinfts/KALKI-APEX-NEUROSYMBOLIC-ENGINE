# KALKI APEX

**Neuro-symbolic, proof-carrying software analysis — built incrementally and fail-closed.**

KALKI APEX is a free-first open-source research project exploring conservative Python program analysis, specification candidate mining, SMT checks, and human-reviewed patch proposals.

> **Stage: early research scaffold.** This repository is not yet a verified bug-fixing engine. It does not prove arbitrary Python program correctness, infer authoritative specifications, or generate trusted automatic repairs.

## Implemented scaffold

- Rust workspace with typed IR, source spans, Tree-sitter Python parsing, a small equality-saturation crate, and CLI inspection.
- Conservative Python requirement mining and Z3 helpers.
- AGES Tri-Fold reference subsystem: Top-k/error-feedback sparsification, SHA-256 hash-linked state ledger, Shannon/power estimates, and deterministic single-process simulator.
- Authenticated AGES v1 binary packet format with HMAC-SHA256, payload bounds, structural validation, and replay-window protection. This is serialization/authentication, not a network transport.
- Optional Triton INT4 dequantization kernel; host/CXL staging and GPUDirect RDMA are not implemented.
- **Aether-Forge foundation:** immutable AST-edit operation-set CRDT, explicit concurrent-edit conflict reporting, fuel-metered Wasmtime guest execution, BLAKE3 linear-memory snapshots, C ABI, authenticated WebSocket signaling relay, and static Git topology SVG generator.
- **Native Python bridge:** PyO3 extension packaged with maturin; Python API exposes bounded Wasm execution and a generation-checked DCD extent-lease model.
- **DCD and sandbox boundary:** deterministic in-memory extent allocator with exclusive host leases and stale-lease rejection; Wasm policy gate rejects host imports and requires the expected exports.
- Rust/Python CI, CodeQL, Aether-Forge CI, architecture, soundness, threat-model, and contribution docs.

## Aether-Forge topology

![Aether-Forge branch topology snapshot](https://raw.githubusercontent.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/telemetry/assets/galaxy-topology.svg)

The image is a static Git-ref snapshot, not CI health or proof of merge compatibility.

See [Aether-Forge implementation and security boundaries](docs/AETHER_FORGE.md), the [PyO3, CXL DCD, and sandbox integration boundary](docs/CXL_DCD_AND_SANDBOX.md), the [DIVINE Observe → Think → Search → Act operating protocol](docs/DIVINE_PROTOCOL.md), and the [agent operating contract](AGENTS.md). The DIVINE watcher records CI failures and external incident signals as GitHub issues; LLM investigation and code changes still require an active authorized session.

## Development

Requirements: Rust stable, Python 3.11+, Node.js 22+, and pip.

    cargo fmt --all -- --check
    cargo test --workspace
    cargo clippy --workspace --all-targets -- -D warnings
    python -m pip install -e ".[dev]"
    pytest -q
    ruff check --select E,F python tests
    node --test visualizer/generate_galaxy.test.js

## Freight Resource Allocation Engine

See [KALKI Freight Resource Allocation Engine](resource-allocation/README.md) for the bounded OR-Tools minimum-cost-flow service, CSV ingestion, PostgreSQL persistence, API authentication, container setup and test suite. This module emits allocation proposals only; it does not execute freight or financial actions.

## 01101983 Autonomous Knowledge Fabric

See the [01101983 Autonomous Knowledge Fabric design](docs/01101983_AUTONOMOUS_KNOWLEDGE_FABRIC_DESIGN.md) for the proposed observation-to-evidence-to-action architecture, canonical event identity, provenance graph, deterministic knowledge evaluation, bounded replication, policy-gated execution, recovery requirements and production acceptance gates. This is an architecture proposal, not a claim that all services are implemented.

## Critical soundness boundary

An SMT result applies only to the exact formula and assumptions supplied. UNSAT does not prove source-level correctness unless source semantics are correctly connected to the encoded obligation. Unsupported syntax, solver UNKNOWN, missing assumptions, or incomplete models must never authorize a proof or patch. AI-generated patches are untrusted. No automatic patch application or merge is enabled.

## AGES boundary

See [AGES implementation boundary](docs/AGES_TRIFOLD.md), [mathematical review](docs/AGES_MATHEMATICAL_REVIEW.md), and [Triton kernel boundary](docs/TRITON_KERNEL_BOUNDARY.md).

## Contributing

Start with a minimal reproducer and a failing test. Document the supported semantic subset and its limits. Never claim test, proof, benchmark, or security results unless backed by recorded runs.
