# Architecture (current scaffold)

## Implemented pipeline pieces

1. Tree-sitter parses Python and preserves byte/line source spans.
2. The conservative syntax tree exposes if/while/for structures, including those nested inside function definitions.
3. Unknown syntax remains an explicit unsupported node with child traversal; syntax errors are surfaced.
4. The `apex-cli` binary prints the preserved syntax/control-flow tree for inspection.
5. A separate `apex-egraph` crate simplifies a deliberately small pure arithmetic language using `egg`.
6. Python helpers provide reference slicing semantics, low-confidence issue-spec candidates, and Z3 formula checks.
7. GitHub Actions can produce a JSON artifact from issue descriptions labelled `spec-mining`.

## AGES Tri-Fold research subsystem\n\nThe optional Python AGES package provides deterministic Top-k/error-feedback experiments, a SHA-256 hash-linked state ledger, and first-order link/energy estimates. It is deliberately marked single-process simulation. An optional Triton kernel dequantizes INT4 from CUDA-resident buffers; host/CXL DMA and GPUDirect RDMA remain out of scope. See docs/AGES_TRIFOLD.md.\n\n## Deliberate separation

The e-graph language is not connected to Python source semantics. Its rewrite rules must not be applied to arbitrary Python programs until a sound lowering pass establishes type, side-effect, exception, and overflow semantics.

The Tree-sitter layer is syntax-preserving, not a complete semantic lifter. Function definitions and other unsupported constructs are retained as opaque nodes whose descendants are traversed for structural analysis.

## Not implemented yet

- Lowering of Python functions and expressions into executable typed ApexIR.
- Path-condition generation and loop invariant obligations.
- Alias-aware heap semantics for mutable objects.
- A sound Python-to-SMT translation.
- Proof certificates and an independent certificate checker.
- Counterexample mapping to Python inputs.
- A trusted automated repair pipeline.

## Non-goals for the bootstrap

No claim of arbitrary Python verification, automatic patch correctness, or autonomous merging.
