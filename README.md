# KALKI APEX

**Neuro-symbolic, proof-carrying software analysis — built incrementally and fail-closed.**

KALKI APEX is an open-source research and engineering project exploring a safe pipeline for Python program analysis, specification mining, SMT-based verification, and human-reviewed patch proposals.

> **Status: bootstrap scaffold.** This repository is not yet a verified bug-fixing engine. The parser lifter, soundness-critical heap model, SMT obligation generator, proof certificates, and GitHub automation are planned components—not implemented capabilities.

## Design principles

- **Evidence before claims:** every verification result must identify the exact program model and assumptions checked.
- **Fail closed:** unsupported syntax or semantics produce UNKNOWN / unsupported, never a proof.
- **Separate proposing from proving:** AI-generated patches are untrusted candidates.
- **Human approval:** no autonomous merge or deployment.
- **Free-first:** local tools and open standards; no mandatory paid API or GPU.

## Workspace

- crates/apex-ir: typed intermediate representation (bootstrap stage).
- python/apex_spec: executable reference helpers for Python string/slice behavior.
- tests: regression tests.

## Development

Requirements: Rust stable, Python 3.11+, and pytest.

```bash
cargo fmt --all -- --check
cargo test --workspace
python -m pip install -e ".[dev]"
pytest -q
```

## Verification status

The current scaffold does **not** prove arbitrary Python program correctness. A future proof report must include source revision, normalized IR, assumptions, solver/version, obligations, result (SAT, UNSAT, or UNKNOWN), and a reproducible certificate. UNSAT is meaningful only for the exact encoded negated obligation; it is not automatically a proof about source code.

See docs/ARCHITECTURE.md and docs/SOUNDNESS.md.

## Contributing

Contributions must include tests and clearly state semantic limitations. Never describe a test pass, proof, benchmark, or security property unless it has been run and recorded.
