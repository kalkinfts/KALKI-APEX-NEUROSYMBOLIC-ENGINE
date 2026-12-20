# Formal specification boundary

## Current executable fragments

### Integer implication helper

Given Z3 expressions for assumptions A and a proposed postcondition P, the helper checks satisfiability of:

`A ∧ ¬P`

- UNSAT: the supplied formula entails P under A.
- SAT: the model is a counterexample to that formula.
- UNKNOWN: no conclusion.

This is a formula-level result only. The helper does not prove that A describes a Python program or that P is the intended contract.

### Bounded string slicing helper

`python_slice_string_bounded(s, N, start, stop, step)` constructs a Z3 string expression using Python's concrete `slice(...).indices(n)` for each possible length n in [0, N].

The caller must assert `Length(s) <= N`. Without this assumption, the expression defaults to the empty string for lengths outside the modeled range and is not equivalent to Python slicing.

The slice bounds and step are concrete integers or None. Symbolic bounds, mutable strings, byte strings, and general sequence objects are not supported.

## Not yet specified

- Python integer overflow (Python integers are unbounded, unlike fixed-width machine integers).
- Exceptions and evaluation order.
- Heap identity, aliasing, mutation, list/dict behavior, and frame conditions.
- Function calls, recursion, generators, async, descriptors, reflection, and native extensions.
- Loop invariants, termination, and concurrency.
- Complete translation from the Tree-sitter syntax tree into SMT.

No source-level proof may be emitted until a sound operational semantics and translation are implemented and independently validated.
