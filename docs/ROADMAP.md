# Roadmap

## Stage 0 — public bootstrap
- [x] Public repository and project charter
- [x] Typed Rust IR with source spans
- [x] Tree-sitter Python parse entrypoint and conservative control-flow syntax tree
- [x] Numeric issue-text candidate miner
- [x] Integer SMT helper and bounded concrete-slice encoding helper
- [x] Regression tests and CI workflows (execution status must be checked in Actions)

## Stage 1 — parser correctness
- [ ] Confirm the Tree-sitter grammar field mappings with parser fixtures
- [ ] Lower function definitions and supported expressions into typed ApexIR
- [ ] Add branch/loop traversal tests for nested functions, async functions, match, try, comprehensions
- [ ] Reject syntax errors and unsupported nodes at the verification boundary

## Stage 2 — semantic model
- [ ] Define a versioned Python semantic subset
- [ ] Model integers, booleans, exceptions, and path conditions
- [ ] Add loop invariant obligations and termination policy
- [ ] Add alias-aware heap semantics before mutable container support

## Stage 3 — verification
- [ ] SMT obligation generator connected to lifted IR
- [ ] Proof report bound to source hash, IR hash, assumptions, solver version, and formula hash
- [ ] Independent certificate checking and counterexample mapping
- [ ] Differential tests against CPython for supported semantics

## Stage 4 — patch proposal workflow
- [ ] Read-only GitHub issue intake
- [ ] Untrusted patch proposal format and isolated test execution
- [ ] Human approval gates; never auto-merge
- [ ] Security review before enabling any write permissions

A roadmap item is not an implemented feature. Release claims require passing tests and reproducible evidence.
