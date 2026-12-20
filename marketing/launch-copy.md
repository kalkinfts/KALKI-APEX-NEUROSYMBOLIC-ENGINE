# KALKI APEX — launch copy

## Short description
A free-first research project exploring proof-carrying, neuro-symbolic program analysis: conservative Python syntax lifting, explicit specification candidates, and SMT checks with transparent limits.

## GitHub announcement
KALKI APEX is now public. The first scaffold includes a typed Rust IR, a Tree-sitter Python syntax-preservation layer, Python slice reference semantics, conservative issue-text spec mining, and small Z3 helpers. The project is early-stage: it does not yet prove arbitrary Python correctness or automatically repair code. We are building the evidence pipeline first—source spans, explicit unsupported syntax, testable obligations, and human review.

Repository: https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE

## Suggested topics
formal-methods, neuro-symbolic-ai, z3, smt, rust, tree-sitter, program-analysis, python, software-verification, proof-carrying-code

## First community request
Review the parser's unsupported-syntax behavior and propose small, testable Python constructs to add next. Please include minimal source examples and expected IR behavior.
