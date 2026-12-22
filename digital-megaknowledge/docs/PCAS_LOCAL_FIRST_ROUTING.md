# Local-first sovereign fallback routing

The hyperbolic router now exposes a deterministic endpoint fallback selector
for model and tool execution. It ranks eligible candidates by:
1. Locality: edge → local node → regional → remote.
2. Explicit operator priority.
3. Measured p95 latency.
4. Stable endpoint ID as a deterministic tie-breaker.

An endpoint is eligible only when it is available, inside the configured p95
latency budget and presents the exact required manifest digest. A fallback
cannot silently replace model weights or tools with a different version.
Selection returns an audit record of endpoints skipped for availability,
manifest mismatch or latency budget.

Health and latency are supplied observations; this function does not probe the
network or assert a performance improvement. If no exact-manifest endpoint is
eligible, it fails closed.
