# KALKI APEX

**Neuro-symbolic, proof-carrying software analysis — built incrementally and fail-closed.**

KALKI APEX is a free-first open-source research project exploring conservative Python program analysis, specification candidate mining, SMT checks, and human-reviewed patch proposals.

> **Stage: early research scaffold.** This repository is not yet a verified bug-fixing engine. It does not prove arbitrary Python program correctness, infer authoritative specifications, or generate trusted automatic repairs.

## Implemented scaffold

- Rust workspace with a typed IR, source-span model, `apex-cli` parser inspection command, and a small `egg` equality-saturation crate for pure arithmetic expressions.
- Tree-sitter Python parser that preserves syntax and traverses branch/loop structures, including nested function bodies. Unsupported syntax remains explicitly marked.
- Python reference semantics for Unicode strings and slices.
- Conservative issue-text miner for a small grammar of numeric constraints.
- Read-only GitHub issue workflow: apply the `spec-mining` label to an issue to produce a JSON artifact. Candidates are low-confidence and require maintainer confirmation.
- Z3 helper for integer implication checks and bounded concrete-slice expressions over symbolic strings.
- AGES Tri-Fold reference subsystem: Top-k/error-feedback sparsification, a SHA-256 hash-linked state ledger, explicit Shannon/power estimates, and a deterministic single-process simulator.
- Authenticated AGES v1 binary packet format (HMAC-SHA256), strict payload bounds, structural validation, and bounded replay-window protection. This is a serialization/authentication layer, not a network transport.\n- Optional Triton INT4 dequantization kernel for CUDA-resident buffers; host/CXL staging and GPUDirect RDMA are not implemented.
- Rust/Python CI, CodeQL workflow, architecture, soundness, threat-model, and contribution docs.

## Development

Requirements: Rust stable, Python 3.11+, and pip.

```bash
cargo fmt --all -- --check
cargo test --workspace
python -m pip install -e ".[dev]"
pytest -q
ruff check --select E,F python tests
```

Inspect a Python file's syntax/control-flow tree (not a proof):

```bash
cargo run -p apex-cli -- examples/sample.py
```

Run the AGES reference simulator (no distributed speedup claim):\n\n```bash\nPYTHONPATH=python python benchmarks/ages_reference.py --dim 8192 --steps 10\n```\n\nMine specification candidates from stdin:

```bash
echo "retry_count must be at least 2" | apex-spec-mine
```

## Critical soundness boundary

An SMT result applies only to the exact formula and assumptions supplied. UNSAT does not prove source-level correctness unless the source program semantics are correctly connected to the encoded obligation. The current string helper requires an explicit maximum-length assumption. No general heap/alias model or full Python semantics is implemented.

Unsupported syntax, solver UNKNOWN, missing assumptions, or incomplete models must never authorize a proof or patch. AI-generated patches are untrusted. No automatic patch application or merge is enabled.

See [Architecture](docs/ARCHITECTURE.md), [Soundness](docs/SOUNDNESS.md), [Specification mining](docs/SPEC_MINING.md), and [Roadmap](docs/ROADMAP.md).

## Contributing

Start with a minimal reproducer and a failing test. Document the supported semantic subset and its limits. Never claim test, proof, benchmark, or security results unless they are backed by recorded runs.
\n## AGES scope\n\nSee [AGES Tri-Fold implementation boundary](docs/AGES_TRIFOLD.md), [mathematical review](docs/AGES_MATHEMATICAL_REVIEW.md), and [Triton kernel boundary](docs/TRITON_KERNEL_BOUNDARY.md). The reference implementation is not a production distributed optimizer and makes no measured speedup or convergence claim.\n