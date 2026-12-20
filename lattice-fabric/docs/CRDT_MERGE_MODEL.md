# Deterministic repository manifest merge

## State model

Each key maps to a register:

`(physical_ms, logical, actor) -> Option<String>`

The version tuple is totally ordered lexicographically. A merge selects the maximum
version independently for each key. Deletion is represented by a versioned
tombstone (`None`), not by removing the key from the CRDT state.

For each key, merge is `max` over a total order. Therefore it is:

- associative: max(max(a,b),c) = max(a,max(b,c))
- commutative: max(a,b) = max(b,a)
- idempotent: max(a,a) = a

The product of these per-key semilattices is itself a join-semilattice. This
proves deterministic convergence of replicas that eventually exchange all
updates, assuming all actors use the same version ordering and retain tombstones.

## Important limits

- This is an LWW-register map, not an OR-Set and not a general Git merge.
- The caller is responsible for generating trustworthy HLC tuples. The library
  validates bounds but does not provide a distributed HLC service.
- Wall-clock skew can cause a later physical timestamp to dominate a causally
  newer update. Use authenticated actor identities and a monitored HLC policy.
- Tombstones must be retained or compacted only after a safe replica-stability
  frontier is proven; deleting them early can resurrect stale values.
- A converged manifest is data, not permission to deploy. The output must be
  schema-validated, policy-checked, signed, reviewed, and promoted separately.

## CLI

```sh
cargo run -p repo-crdt --bin repo-crdt-merge -- merged.json replica-a.json replica-b.json
```

The CLI reads bounded JSON states, merges them, and atomically replaces the
output file. It does not push Git commits, mutate branches, or deploy workloads.
