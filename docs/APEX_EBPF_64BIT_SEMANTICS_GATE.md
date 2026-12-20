# 64-bit eBPF semantics — implementation and release gates

## Decision

Do not use a large pretrained model, a GPU fixed-point lattice, or an LLM-generated explanation as the authority for eBPF correctness. Use a versioned eBPF ISA model, differential execution against a pinned Linux kernel, the in-kernel verifier, and independently replayable proof artifacts. Models may propose transformations; they cannot approve them.

The current `crates/apex-bpf-ir` is a bounded straight-line 64-bit bit-vector VM seed. It is not a Linux eBPF bytecode decoder, verifier, JIT model, or proof system. The Q16.48 GPU work is a separate compute track.

## Exact current gaps

1. **Register file:** the crate models writable registers r0-r9 only. Linux eBPF has r0-r10; r10 is the read-only frame pointer. The current representation cannot express pointer-valued register types or verifier state.
2. **Instruction encoding:** current `Instruction` is a custom Rust enum with custom canonical bytes. It does not decode or encode the Linux 8-byte `struct bpf_insn` format, its dst/src nibbles, signed 16-bit offset, signed 32-bit immediate, or the two-slot `LD_IMM64` form.
3. **ALU width:** current operations are 64-bit only. eBPF distinguishes ALU64 and ALU32; ALU32 results are zero-extended to 64 bits. Signed and unsigned comparisons, immediate forms, endian conversion, division/modulo, negation and other ISA operations need exact instruction-specific semantics.
4. **Control flow:** current programs are straight-line and require EXIT last. Real eBPF uses conditional/unconditional jumps, relative offsets, subprogram calls, bounded loops subject to kernel/version verifier rules, and multiple reachable paths.
5. **Memory and pointers:** no stack, packet/context memory, map values, ring buffers, helper/kfunc effects, pointer provenance, alignment, bounds, lifetime or aliasing are represented.
6. **Verifier model:** structural validation is not the Linux verifier. Kernel verifier acceptance depends on program type, attach type, kernel version/configuration, helper availability, BTF, capabilities and verifier state propagation.
7. **SMT:** `to_smt2()` emits a query for the current custom straight-line interpreter. It does not invoke Z3, produce an independently replayable proof, model verifier safety, or establish equivalence to kernel execution.
8. **Deployment:** canonical bytes and hashes identify the custom IR artifact, not necessarily the exact kernel-loaded bytecode, JIT image, maps, helper ABI or link-update target. No live load/link-update implementation is established by this crate.

## Recommended architecture

Keep the current crate as a small pure bit-vector semantics module. Add a separate Linux-targeted crate rather than pretending the existing IR already is eBPF:

- `crates/apex-ebpf-isa/`: exact 8-byte instruction decoder/encoder; versioned ISA profiles; ALU32/ALU64, JMP32/JMP64, loads/stores, atomics, calls, EXIT and LD_IMM64.
- `crates/apex-ebpf-state/`: typed abstract registers, r10 frame pointer, stack slots, pointer provenance, packet/context/map bounds, helper/kfunc contracts, reference/lifetime tracking and side-effect model.
- `crates/apex-ebpf-verifier-model/`: bounded CFG construction, path-sensitive abstract interpretation and explicit kernel-profile assumptions. This is a research model, never a replacement for the kernel verifier.
- `crates/apex-ebpf-smt/`: bit-vector and memory transition encoding, query generation, solver invocation, model/counterexample parsing, proof/evidence format and independent replay.
- `crates/apex-ebpf-kernel-tests/`: privileged integration harness that loads exact artifacts with `BPF_PROG_LOAD`, records verifier logs, runs known-answer tests and captures kernel release/config/BTF/helper metadata.
- `crates/apex-ebpf-deploy/`: only after the preceding gates; exact program/map/link identity, atomic update, canary, telemetry, rollback and capability checks.

Keep `apex-lattice` independent. It may be reused for content-addressing or deterministic integer primitives only where semantics match; do not substitute Q16.48 arithmetic for eBPF's specified 32/64-bit machine arithmetic.

## Proof and optimization contract

A rewrite is eligible only when:
- source and target are decoded from exact bytecode with a declared ISA/kernel profile;
- the CFG, register width, immediate sign-extension, branch targets and side effects are modeled;
- pointer/memory preconditions are explicit and derived from verifier state, not guessed from telemetry;
- a solver finds no counterexample under those explicit assumptions;
- the proof/evidence binds hashes of source bytes, target bytes, semantic profile, assumptions, solver version/options and proof transcript;
- an independent checker replays the evidence;
- the Linux verifier accepts the exact target program;
- differential runtime tests show matching observable behavior for the supported input domain.

Telemetry may select a guarded specialization, but it cannot silently become a global equivalence assumption. Preserve a verified baseline and deopt/fallback path.

## Test strategy

### Gate 0 — pure ISA semantics
- Decode/encode round trips for every supported instruction class.
- Reject malformed/truncated LD_IMM64 pairs, reserved bits, invalid registers and invalid opcode combinations.
- ALU32 zero-extension and ALU64 wraparound known-answer tests.
- Signed/unsigned compare boundary tests around 0, INT32_MAX, INT32_MIN, INT64_MAX and INT64_MIN.
- Immediate sign-extension, shift masks, endian conversion, divide-by-zero and overflow semantics per the selected ISA profile.
- Branch-offset and instruction-slot target validation.

### Gate 1 — abstract verifier state
- r10 is read-only and frame-pointer-relative.
- Stack initialization, alignment, bounds and lifetime.
- Packet/map/context pointer range refinement.
- Helper argument/return contracts and clobber rules.
- Branch-join soundness and loop termination/budget behavior.

### Gate 2 — solver differential
- Compare interpreter results with a pinned reference interpreter or kernel-run output.
- Generate SMT queries for source/target equivalence.
- Include counterexample fixtures that must be SAT and equivalence fixtures that must be UNSAT.
- Independently replay proof evidence; solver output text alone is not a proof.

### Gate 3 — Linux kernel verifier
- Load exact bytecode using `BPF_PROG_LOAD` in a controlled Linux VM/runner.
- Capture kernel version, config, BTF, program type, attach type, capabilities, helper set and full verifier log.
- Test accepted and rejected fixtures. Never infer kernel acceptance from the Rust model.

### Gate 4 — deployment safety
- Bind artifact hash to loaded program identity and maps.
- Require signed approval and canary before link update.
- Confirm rollback restores the exact previous artifact.
- No automatic production update based only on model output, solver `unsat`, or telemetry.

## CI and benchmark policy

CI must run pure Rust tests, formatting, clippy, decoder fuzz/property tests and solver tests where Z3 is installed. Kernel integration tests run in a pinned privileged Linux runner and must publish the exact kernel metadata and verifier logs. GPU/CUDA/NCCL benchmarks are separate hardware-labelled workflows.

A benchmark result is valid only if its JSON artifact includes commit SHA, workload hash, compiler/tool versions, kernel version, hardware topology, warmup/iteration counts, raw samples, p50/p95/p99, correctness result and artifact hash. Do not check in invented results or treat placeholder values as measurements.

## Merge gate

Keep this work in draft until:
- all pure semantic tests pass;
- decoder fuzzing finds no panic or noncanonical acceptance;
- solver counterexample fixtures and independent replay pass;
- pinned-kernel verifier integration accepts/rejects the expected fixtures;
- artifact identity and rollback tests pass;
- human review approves the exact commit SHA.

No merge, kernel attachment, BPF_LINK_UPDATE or production claim follows merely from passing the current straight-line IR tests.

## Repository-enforced review configuration

The workflow `.github/workflows/ebpf-semantic-gate.yml` runs formatting, the existing eBPF IR tests and clippy, then pauses at the `ebpf-proof-review` protected environment for pull requests. A repository administrator must configure that environment in GitHub Settings → Environments with required reviewers, and configure the target branch ruleset to require both the `eBPF static semantics (not kernel verification)` and `eBPF proof design human approval` checks. A workflow file cannot itself create protected reviewers or branch-protection rules.

The current workflow validates only the existing custom IR subset. It does not run privileged `BPF_PROG_LOAD` tests; those remain blocked until a dedicated pinned Linux kernel runner and integration harness are provisioned.
