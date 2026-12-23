# UTOPIA3000 Replication Studio

A zero-dependency browser application and deterministic discrete-event simulator for exploring multi-node replication behavior.

## Open locally

Serve this directory over HTTP (ES modules require an HTTP origin in many browsers):

```bash
cd replication-studio
python3 -m http.server 8080
```

Open `http://localhost:8080`. No account, API key, cloud database, paid service, or external library is required.

## Browser controls

- Create a network of 2–16 nodes with a repeatable seed.
- Write sample events to online nodes.
- Partition and heal the network.
- Set bounded messages per peer per round and deterministic packet loss.
- Crash and restart nodes to model missed updates and catch-up.
- Inject tampering and actor-sequence equivocation.
- Inspect per-node accepted/quarantined events and derived state roots.
- Export a JSON experiment report for comparison and audit.

## Test suite

Run the deterministic test suite with Node.js 22 or later:

```bash
node --test replication-studio/simulator.test.mjs
```

Covered behaviors:
1. Partition healing and eventual convergence among honest online replicas.
2. Repeatability for identical seeds and action sequences.
3. Offline-node catch-up after restart.
4. Tampered-event quarantine.
5. Per-peer/per-round message budget enforcement.
6. Actor/sequence equivocation detection and quarantine.
7. Safe handling of special object keys.
8. Rejection of overlapping partition assignments.
9. Rejection of writes from offline nodes.
10. Rejection of oversized values before event creation.
11. Deterministic tombstone/delete handling.
12. Repeatable packet loss under a fixed seed.
13. Oversized wire-message rejection.
14. Browser UI smoke checks for controls and simulation-boundary notice.

The existing Python anti-entropy reference-model suite is also available with `pytest -q tests/test_anti_entropy_recovery.py`; the Rust workspace has its own `cargo test --workspace --locked` checks.

## Advantages

- Reproducible experiments: seed + inputs + action sequence produce a stable report.
- Cheap fault exploration before allocating physical nodes.
- Visibility into convergence, packet loss, payload volume, message budgets and rejected events.
- Portable: runs locally or can be hosted as static files.
- No telemetry leaves the browser; no server endpoint is configured.
- Test cases can become acceptance criteria for the Rust/QUIC integration layer.

## Important limits

This is a **simulation**, not the production APEX transport or a cryptographic implementation.

- The displayed FNV-1a checksum is a deterministic UI checksum, not BLAKE3 or a security primitive.
- Event authenticity is modeled with a tamper flag; no Ed25519/ML-DSA signature is generated or verified here.
- The event loop models bounded anti-entropy; it does not open sockets or implement QUIC, gRPC, NATS or RocksDB.
- LWW convergence is tested for the model's total ordering; it is not a BFT consensus protocol.
- It does not prove source-data truth, sensor integrity, independent hardware failure or production availability.

Use these scenarios to develop and test the protocol. Run separate multi-process integration tests against the real Rust crates before making network-security or production-readiness claims.

## Hosting

The directory is static and can be deployed as a static-site root on Netlify, GitHub Pages or any HTTPS static host. Publish the contents of `replication-studio/`; no build command is needed. HTTPS is recommended for secure-context browser features and future WebCrypto integrations.
