# AGES Tri-Fold: implementation boundary

## Implemented in this increment

- **Air:** deterministic NumPy Top-k sparsification with float16 values and error-feedback residuals.
- **Gold:** deterministic SHA-256 content-addressed state commits with parent links. This is an append-only experiment ledger, not Git, CRDT consensus, quorum replication, or a lock-free distributed database.
- **Energy-Speed:** Shannon-capacity upper-bound and first-order dynamic-power estimates with explicit units. Mixing weights are a heuristic, not an Euler-Lagrange solution.
- **Node:** deterministic single-process composition of the three components for tests and experiments.

## Not implemented or proven

This implementation does not establish convergence of asynchronous distributed SGD, a 1.2x speedup, zero communication overhead, zero thermal throttling, or Landauer-limited operation. Error feedback alone is not a universal convergence proof; assumptions about the objective, stochastic gradients, compressor, learning rate, delay, and aggregation are required.

A Git branch is not a CRDT. A hash-linked ledger does not provide consensus, availability, conflict-free state merging, or authenticity. A weighted average of three model states is an experiment policy, not a proof of convergence.

The Shannon expression is an idealized channel-capacity upper bound. Real goodput depends on coding, protocol overhead, congestion, retransmission, topology, and hardware. The power expression C_eff * V^2 * f is a first-order estimate; it omits leakage, memory, interconnect, and device-specific calibration.

## Benchmark policy

benchmarks/ages_reference.py measures local NumPy execution only. It does not simulate a network baseline, claim a speedup, or stand in for GPU/CXL measurements. Hardware performance gates must run on a declared hardware runner and record device, driver, clocks, topology, payload, warm-up, repetitions, and percentile latency.

## Next engineering gates

1. Add a versioned wire format and authenticated transport with replay protection.
2. Define ledger validation, causal parent completeness, conflict policy, and durable storage.
3. Specify the distributed optimizer and its assumptions before stating convergence results.
4. Add real multi-process/network tests with injected delay, loss, duplication, and reordering.
5. Add optional Triton/CUDA kernels only with hardware-backed correctness and latency artifacts.
6. Calibrate thermal and energy telemetry against actual device sensors before enabling scheduling decisions.
