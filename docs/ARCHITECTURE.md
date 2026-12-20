# Architecture (bootstrap)

## Intended pipeline

1. Parse Python source with Tree-sitter while preserving byte and line spans.
2. Lift only supported constructs into typed ApexIR.
3. Mark every unsupported construct explicitly; never erase it.
4. Build path conditions and loop obligations.
5. Encode a documented subset of Python semantics into SMT.
6. Ask the solver for a result and retain the exact query.
7. Emit a proof report bound to source hash, IR hash, assumptions, solver version, and obligation.
8. Treat AI patches as untrusted proposals; require independent tests and human review.

## Current implementation

- Rust: a small typed IR with source spans and explicit unsupported nodes.
- Python: executable reference helpers for native string-slice behavior.
- Not implemented yet: Tree-sitter parser/lifter, alias-aware heap, SMT translation, proof certificates, GitHub issue workflow, model proposer.

## Non-goals for the bootstrap

No claim of arbitrary Python verification, automatic patch correctness, or autonomous merging.
