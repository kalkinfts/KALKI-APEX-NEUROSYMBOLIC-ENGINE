# PCEK Typed Invariant Compiler

The crate kalki-pce-kernel exposes spec_compiler::compile_invariant_spec_json. It compiles a bounded typed JSON AST into the existing SSA/SMT obligation and binds four 64-bit limbs of the exact PCEK bytecode digest.

This is the safe boundary for model-assisted formalization: an LLM may propose the JSON AST, but the compiler accepts only the fixed grammar below. It does not parse arbitrary natural-language claims or execute generated source.

## Example

    {
      "variables": ["balance", "amount"],
      "assumptions": [
        {"kind":"ge","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]},
        {"kind":"gt","value":[{"kind":"var","value":"amount"},{"kind":"const","value":0}]}
      ],
      "postcondition": {
        "kind":"ge",
        "value":[
          {"kind":"sub","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]},
          {"kind":"const","value":0}
        ]
      }
    }

Supported integer nodes: var, const, add, sub, mul.
Supported boolean nodes: eq, le, lt, ge, gt, and, not.

## Hard limits

- JSON input: 16 KiB maximum.
- Variables: 64 maximum.
- Assumptions: 1..128.
- AST nodes: 1,024 maximum.
- AST depth: 32 maximum.
- Integer variables must be declared; undeclared names and malformed symbols are rejected.
- The generated SMT-LIB query negates the postcondition. Only a Z3 UNSAT result passes the existing admission gate; SAT, UNKNOWN, timeout and unavailable solver fail closed.

## Scope boundary

Z3 proves only that the generated integer formula is unsatisfiable under the supplied assumptions. It does not prove that an arbitrary LLM interpretation is correct, that the formula captures all bytecode semantics, or that external side effects are safe. PCEK's decoder and checked interpreter independently constrain the supported bytecode. A future semantic refinement must connect each admitted opcode and state transition to a reviewed formal semantics before stronger PCC claims are justified.

Run:

    cargo test -p kalki-pce-kernel
