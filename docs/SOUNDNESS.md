# Soundness contract

KALKI APEX must fail closed.

- A parser must preserve source spans and report unsupported syntax.
- A translation must state its supported semantic subset.
- Heap and alias models must account for identity, mutation, length, exceptions, and frame conditions before claims about Python containers are made.
- A solver result applies only to the exact encoded formula and assumptions.
- UNSAT on a negated postcondition is not a source-level proof unless the program semantics are correctly connected to that formula.
- SAT should include a counterexample only when the model can be mapped back to source inputs.
- UNKNOWN, timeout, unsupported syntax, missing invariants, or incomplete models must never authorize a proof or patch.
- Natural-language specifications are suggestions requiring confirmation, not ground truth.
- AI-generated edits are untrusted. No automatic merge.

Every future proof artifact must include: source revision/hash, IR hash, semantic profile, assumptions, generated obligations, solver name/version/options, result, and a reproducible certificate or an explicit statement that no certificate is available.
