# APEX BPF-IR v0.1 — implementation note

**Status:** executable deterministic subset; not Linux eBPF bytecode, not a kernel verifier, not a Z3 verdict, and not a zkVM proof.

## Scope

The `apex-bpf-ir` Rust crate adds a small, bounded, 64-bit instruction language with:
- ten writable 64-bit registers;
- fixed-width wrapping arithmetic and bitwise operations;
- masked 6-bit shift amounts;
- distinct signed and unsigned comparisons;
- explicit terminal `Exit`;
- a 4,096-instruction cap;
- deterministic, versioned, domain-separated canonical bytes;
- a straight-line SMT-LIB2 bit-vector query emitter.

The interpreter is the executable reference semantics for this subset. Unsupported capabilities are absent rather than approximated: memory, pointer provenance, helpers, branches, loops, floating point, clocks, randomness, syscalls, networking and host state are out of scope.

## Trust boundary

Validation is mandatory before interpretation, canonical encoding or SMT emission. Register 10 and above are rejected. The program must be non-empty and end in exactly one terminal `Exit`. A valid SMT-LIB string is only a query; no solver was invoked and no theorem is claimed. The next integration step is an independently executed Z3 process with pinned version, timeout, resource limits and fail-closed handling of `unknown`, timeout and malformed output.

## Conformance tests

The crate tests cover wrapping overflow, shift masking, signed/unsigned comparison distinction, invalid registers, terminal exit requirements, canonical encoding stability, SMT operator selection and instruction-budget rejection.

## Next gates

1. Run root Rust CI and confirm the PR head SHA.
2. Add independent SMT solver execution and differential tests.
3. Add bounded memory semantics only with pointer/bounds tests.
4. Add branch/path semantics before considering loops.
5. Select and benchmark a concrete zkVM backend before claiming proof generation.
