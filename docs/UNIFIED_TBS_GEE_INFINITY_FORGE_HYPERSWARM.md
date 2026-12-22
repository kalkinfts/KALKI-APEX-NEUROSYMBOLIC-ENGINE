# Unified KALKI Execution Fabric: TBS-GEE, DVDE, Infinity Forge and Hyper-Swarm

Status: architecture specification / implementation gates. This document does not assert that GPU, multi-node, Z3, MCP, NVSHMEM, CXL, or 2-million-agent runtime capabilities are deployed.

## 1. Canonical architecture

The systems are one fabric with independently versioned contracts:
1. APEX control plane — authenticated task ingress, policy, typed execution envelopes, audit, quotas, release gates.
2. Infinity Forge orchestration — bounded persona selection, Petri-net workflow state, AST/import dependency analysis, isolated Git worktrees, patch validation, review and merge proposal.
3. TBS-GEE scheduler — graph partition candidates, measured cross-district communication, energy/thermal/latency budgets, bounded staleness and local stability monitors.
4. DVDE arithmetic — explicit integer formats, overflow/rounding contracts, deterministic kernels and canonical tensor encodings.
5. Hyper-Swarm runtime — bounded actor state, per-district mailboxes, backpressure, sequence/epoch validation and fault containment.
6. Evidence plane — unit/integration tests, solver transcripts, reproducible benchmarks, state commitments, provenance and signed approvals.
7. Adapters — CPU reference first; WebGPU, CUDA, NCCL, UCX/NVSHMEM, CXL and edge transports are optional capability-gated implementations.

No layer may promote an unverified proposal into a production capability.

## 2. Corrections to the submitted mathematical claims

### Spectral partitioning
The submitted activation Frobenius-norm proxy is not a Cheeger boundary flux and does not estimate a graph cut by itself. A production partitioner needs a versioned weighted graph: vertices, edges, weights, partition constraints, measured communication bytes/time, and a defined objective (normalized cut or conductance). Spectral embedding is a candidate generator; evaluate cut quality and load balance against measured traces. Repartition only at safe epochs and retain rollback.

### Lyapunov gate
A local scalar energy decrease does not, by itself, prove global convergence for non-convex asynchronous distributed training. A valid theorem needs stated assumptions on objective smoothness, stochastic gradient noise, step sizes, delay bounds, connectivity, update rules and bounded parameter/gradient norms. Until a theorem and matching implementation exist, this is a heuristic stability alarm, not a convergence proof.
The submitted first-step value of previous energy is infinity, which forces an initial sync. Its energy is measured before optimizer.step(), while the next energy includes a different model/gradient phase. Define the sampling point, anchor update, gradient lifecycle, finite initialization and per-epoch clock semantics explicitly.

### Gossip and communication
isend(...).wait() and irecv(...).wait() are blocking completion waits, so the sample is not zero-blocking. time.time()-based peer choice is nondeterministic and does not establish safe pairing. Production transport needs a deterministic peer schedule, rank/epoch membership, message IDs, authenticated envelopes, bounded queues, timeout/cancellation, completion semantics, duplicate/replay handling, and restart recovery. Never blend arbitrary parameter tensors without model-version and optimizer-state compatibility.

### Fixed point and reproducibility
Integer addition modulo 2^64 is associative. Saturating addition, checked signed addition, rounded multiplication, normalization and nonlinear approximations are not generally associative. Each operation needs a versioned contract and tests. Quantization itself is lossy; deterministic does not mean equivalent to FP training. Benchmark accuracy, convergence and task quality, not only bit equality.

### Hyper-swarm capacity
2,000,000 x (128 + 64) bytes = 384,000,000 bytes (~366.2 MiB), excluding allocator, queues, indexes, replicas, runtime metadata and alignment. This does not establish that it fits GPU L2. A single 1,000-agent district is not automatically one CUDA thread block. The example mixes 1,000 and 1,024, has incomplete packet writes, and lacks ring overflow protection, producer/consumer sequence protocol, remote completion, and initialization. The 38.4 GB/s example is arithmetic only, not measured fabric utilization. No 2M concurrency, 1.2us latency, 90% savings or convergence claim without real hardware measurements.

## 3. Infinity Forge safety contract

- Persona selection is top-k candidate routing, not O(1) semantic search. Use deterministic lexical/hash routing as a baseline; add a real embedding model/index only when locally available and benchmarked.
- Petri-net places carry typed artifacts and immutable provenance. Transitions declare inputs, outputs, timeout, retry policy, idempotency and authorization.
- AST dependency graph is conservative: parse supported languages, include imports/build manifests/generated-code relationships, and mark unresolved dependencies as shared/global. Do not assign overlapping or unknown dependency closures to concurrent writers.
- Each worker gets a unique branch and worktree. Patches are parsed, path allow-listed, size-limited, diff-reviewed, tested and scanned before any integration.
- No LLM-provided shell command is executed. Verification commands are repository-owned allow-listed scripts, invoked without shell interpolation and with time/resource limits.
- Never auto-merge agent output. Create a PR after tests and human review; preserve rollback refs.
- Episodic memory stores task hash, source SHA, tool/model identity, artifacts, verification evidence, outcome and timestamps. Retrieval is advisory; memory cannot override current source or policy.
- SQLite WAL is a local single-host persistence option, not shared multi-node consensus. Multi-process access needs explicit transaction/locking policy; multi-node memory requires a service backend and authorization.
- Inference endpoints must use provider-specific documented base URLs and API schemas. Do not use homepage URLs as API endpoints. Secrets are environment/secret-store inputs and never logged.

## 4. Petri-net workflow

RECEIVED -> POLICY_CHECKED -> PLANNED -> PARTITIONED -> ASSIGNED -> PATCHED -> STATIC_CHECKED -> TESTED -> REVIEWED -> PR_READY -> HUMAN_APPROVED -> MERGED

Failure transitions go to QUARANTINED or RETRY_WAIT; merge is impossible unless all required evidence tokens exist. A transition is idempotent and records the input artifact hashes and output artifact hashes.

## 5. Staged implementation and acceptance gates

| Gate | Deliverable | Required evidence |
|---|---|---|
| G0 | Architecture and contracts | schemas, threat model, decision records |
| G1 | CPU-only TBS scheduler simulator | graph fixtures, partition metrics, stability alarm tests, deterministic replay |
| G2 | Infinity Forge core | Petri-net state machine, SQLite migrations, AST partitioner, disjointness checks, patch sandbox tests |
| G3 | Formal gates | pinned Z3, generated constraints, SAT counterexamples, UNSAT proof/replay where applicable |
| G4 | DVDE kernels | arithmetic vectors, overflow/fuzz tests, independent high-precision error analysis |
| G5 | Actor/mailbox transport | bounded queues, sequence protocol, replay/overflow tests, crash/restart tests |
| G6 | GPU adapters | pinned CUDA/Triton/WebGPU toolchains, hardware CI, CPU/GPU differential vectors |
| G7 | Multi-node fabric | actual topology inventory, authenticated peers, fault injection, measured p50/p95/p99 |
| G8 | Production release | security review, backup/restore drill, observability, quotas, rollback, human approval |

Do not skip gates. If target hardware is unavailable, keep the adapter behind a feature flag and report it as untested.

## 6. Default execution profile

Until hardware is explicitly inventoried, target CPU-first portable development with deterministic Rust reference implementations and Python orchestration. Do not assume Blackwell/Rubin, CUDA, NVSHMEM, InfiniBand, RoCE, CXL or multi-GPU availability. The current user context includes mobile/low-memory development devices; therefore GPU-specific build dependencies must remain optional and must not break the default build.

## 7. Release and backup policy

A Git branch is a restore point, not an independent backup. Back up source refs, issue/PR metadata, database exports, deployment configuration and user-owned artifacts separately. Never export secrets into repository files. Test restore before declaring backup complete.

A PR is merge-eligible only when its exact head SHA has all required checks green, review threads are resolved, independent approval exists, base dependencies are satisfied and the merge is explicitly authorized. No automation may bypass branch protection or human approval.
