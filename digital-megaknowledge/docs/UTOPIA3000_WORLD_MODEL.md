# UTOPIA3000 — World Model and Execution Contract

Status: architecture contract and implementation target; not a claim that a populated live Earth twin already exists.

## 1. Purpose and scale

UTOPIA3000 is a digital world model connected to real-world data only through authenticated, permissioned adapters. It is not a physical expansion of Earth and does not exercise authority over people or infrastructure.

- `world_id`: `utopia3000`
- `world_epoch`: `01101983` (public domain-separation/version label; never a secret)
- `simulation_scale_factor`: 1.2 (dimensionless)
- `linear_geometry_scale`: 1.2 relative to the selected Earth reference dataset
- `surface_area_scale`: 1.44 when the same geometric transform is applied uniformly
- `volume_scale`: 1.728 for a uniformly scaled 3-D model
- `physical_measurements`: retain their real-world units and values; never multiply observed temperature, population, energy, gravity, or economic measurements by the simulation scale.
- `world_mode`: `digital_twin | simulation | hybrid`
- `data_class`: `observed | derived | simulated | forecast | unknown`

A renderer may scale map geometry, but every record must preserve its original coordinate reference system, source geometry, and transform metadata. Real-world observations and simulated values must never be silently mixed.

## 2. Ten enforceable software laws

1. **Evidence before assertion.** Every externally sourced fact carries provenance, source identity, retrieval time, valid time, confidence, and a verifiable content digest. Unverified claims remain explicitly unverified.
2. **Canonical bytes before cryptography.** Every signed object uses a specified canonical encoding profile. The current APEX protocol must not be mislabeled RFC 8785 or deterministic CBOR unless a conforming implementation and cross-language test vectors exist.
3. **Authenticate every mutation.** Writes require a registered signing identity, valid key epoch, signature verification, authorization policy, and domain separation. User display names are not cryptographic identities.
4. **Monotonic, replay-safe commits.** Each actor has a durable sequence; each event binds its previous root, epoch, unique event ID/nonce, and causal metadata. Replays and forks are rejected.
5. **Append-only evidence.** Accepted events are durably logged before acknowledgement. Hash-chain verification, checkpoint verification, and recovery replay are mandatory.
6. **Deterministic derivation.** Knowledge rules execute in a bounded deterministic engine. Rule versions, input facts, derivation proofs, resource budgets, and outputs are recorded.
7. **Convergent replication, explicit finality.** CRDT merge semantics must be property-tested for commutativity, associativity, and idempotence. CRDT convergence is not BFT consensus; finality requires a separately implemented and verified quorum protocol.
8. **Least privilege and human control.** Agents receive scoped, revocable capabilities. Safety-critical physical actions require explicit policy authorization and, where configured, human or multi-party approval. No model may grant itself authority.
9. **Bounded resources and graceful degradation.** Every parser, queue, proof store, replication stream, and rule evaluation has byte, count, time, and rate limits. Over-budget work fails closed without publishing partial state.
10. **Recoverability and independent verification.** Backups, key recovery, disaster recovery, audit exports, and restore drills are tested. A successful unit test is not a production certification.

## 3. World hierarchy and entities

The canonical graph is:

`World -> Planet -> Continent -> Region -> CountryOrTerritory -> AdministrativeArea -> Settlement -> Site -> Facility -> Asset -> Sensor`

Additional first-class entities:
- `Biome`, `Watershed`, `WaterBody`, `ProtectedArea`, `Habitat`, `SpeciesObservation`
- `RoadSegment`, `RailSegment`, `Port`, `Airport`, `GridNode`, `PowerPlant`, `TelecomSite`
- `Organization`, `PublicService`, `School`, `Hospital`, `ResearchInstitution`
- `NetworkNode`, `Cluster`, `Workload`, `Agent`, `Policy`, `KeyRecord`
- `Observation`, `Fact`, `Claim`, `EvidenceArtifact`, `Derivation`, `Conflict`, `Decision`, `Incident`, `Checkpoint`

Every entity has: `id`, `type`, `name`, `description`, `parent_ids[]`, `geometry`, `crs`, `attributes{}`, `source_refs[]`, `provenance`, `created_at`, `updated_at`, `valid_from`, `valid_to`, `observed_at`, `recorded_at`, `confidence`, `status`, `classification`, `schema_version`, `content_hash`.

## 4. Real-time observation catalogue

These are valuable live feeds, not claims that feeds are already connected. Each feed adapter must report source, measurement, unit, location, observed timestamp, received timestamp, sampling interval, uncertainty, quality flags, signature/provenance, retention class, and freshness state.

| Domain | Valuable live fields |
|---|---|
| Weather | temperature, humidity, pressure, wind speed/direction, precipitation, cloud cover, UV, forecast horizon |
| Water | river level, flow rate, reservoir level, rainfall accumulation, water quality, flood alerts |
| Earth systems | seismic events, ground motion, volcanic alerts, land cover, wildfire detections |
| Environment | air quality, particulate matter, CO2, noise, soil moisture, biodiversity observations |
| Energy | generation, demand, grid frequency, voltage, outages, storage state, renewable share |
| Mobility | traffic speed, congestion, transit positions, service disruption, port/airport status |
| Connectivity | node reachability, RTT, packet loss, jitter, bandwidth, queue depth, certificate expiry |
| Infrastructure | facility health, equipment telemetry, maintenance state, outage and incident status |
| Economy | published market prices, commodity indices, exchange rates, supply-chain events, source timestamp |
| Public services | published service status, emergency notices, capacity aggregates, service availability |
| KALKI runtime | CPU/memory/storage, queue backlog, event lag, proof latency, ledger head, replication lag, policy denials |
| Knowledge quality | source freshness, confidence distribution, contradiction count, unresolved claims, proof coverage |

Never infer a missing live value. Use `unknown`, `stale`, or `unavailable` with a reason.

## 5. Mandatory observation envelope

Required fields:
- `record_id`, `world_id`, `world_epoch`, `entity_id`, `field_path`
- `value`, `unit`, `data_class`, `source_id`, `source_uri` (when public and safe)
- `observed_at`, `received_at`, `valid_from`, `valid_to`
- `sequence`, `prev_root`, `event_id`, `nonce`, `actor_key_id`
- `signature`, `content_hash`, `schema_version`, `encoding_profile`
- `confidence`, `uncertainty`, `quality_flags[]`, `freshness`
- `privacy_class`, `retention_policy`, `authorization_policy`
- `transform_id`, `transform_version`, `derivation_proof_ref`
- `ingest_status`, `verification_status`, `replication_status`

No API key, bearer token, private key, recovery phrase, or master secret belongs in this envelope, source control, logs, or public provenance.

## 6. Knowledge derivation pipeline

1. Ingest an authenticated source envelope.
2. Validate schema, bounds, signature, key validity, source policy, and time window.
3. Persist the accepted raw event to the append-only ledger.
4. Normalize units and coordinates using versioned deterministic transforms.
5. Emit typed facts with provenance links to the source event.
6. Run bounded semi-naive Datalog derivation through `PcasEngine`.
7. Store derivation proofs and resulting fact identifiers.
8. Replicate using authenticated transport and bounded anti-entropy.
9. Reconcile conflicts under explicit deterministic rules; never equate a CRDT merge with BFT finality.
10. Publish queryable world state with confidence, freshness, and audit trail.

## 7. KALKI / INFINITY repository integration contract

This table defines intended responsibilities, not a claim that every adapter is already implemented.

| Repository | Integration responsibility |
|---|---|
| KALKI-APEX-NEUROSYMBOLIC-ENGINE | Event ledger, PCAS/Datalog derivation, authenticated transport, policy admission, node CLI |
| KALKI-SOVEREIGN-EXECUTION-FABRIC | Canonical world contract, append-only project memory, provenance and decision index |
| Infinity-Core-OS | Local runtime and operator-facing world services |
| Infinity-Core | Client/API integration and state visualization |
| INFINITY-MEMORY | Retrieval, memory indexing, provenance-aware recall |
| Aethelgard-Mesh | Mesh transport and peer topology integration |
| UQOS-Security-Plugin | Security posture, policy checks, verification interface |
| Infinity-APK2 / InfinityAPK- | Mobile observation and operator clients; no embedded master secrets |

Each repository adapter must declare contract version, supported capabilities, unsupported capabilities, tests, and last verified commit. A contract document is not an executable adapter.

## 8. Security and cryptography profile

Current verified APEX capabilities include a BLAKE3 hash-chained event ledger, Ed25519-authenticated peer/frame paths, TLS-protected QUIC transport, epoch binding, replay/causal checks, and bounded transactional PCAS evaluation. Protocol serialization is implementation-specific today; do not claim RFC 8785 JCS or RFC 8949 deterministic CBOR conformance without dedicated conformance tests.

Not yet certified/implemented by this contract: FIPS 140-3 HSM, SPIFFE/SPIRE, XChaCha20-Poly1305 application payload encryption, ML-KEM/ML-DSA hybrid operation, FROST threshold signing, Shamir recovery, TEE remote attestation, zkVM telemetry proofs, or BFT quorum finality. Add each only with a pinned implementation, threat model, test vectors, adversarial tests, and independent review.

## 9. Operational state and acceptance gates

Node status: `provisioning | healthy | degraded | isolated | quarantined | retired`.

Every service reports:
- liveness, readiness, version, commit SHA, configuration digest
- CPU, memory, disk, queue depth, event throughput, error rate
- ledger head/root, last verified checkpoint, replay position
- peer count, replication lag, rejected frames, key age
- proof queue, derivation latency, rule-budget exhaustion
- backup age, restore-test result, incident state

Release gates:
- deterministic replay produces identical roots across supported platforms
- tamper, replay, fork, stale-key, malformed-input, and over-budget tests reject safely
- property tests prove CRDT laws for supported data types
- recovery restores from a clean backup and verifies every checkpoint
- no secrets in git history, artifacts, logs, or test fixtures
- load, soak, partition, crash, and upgrade tests meet published SLOs
- security review and operational runbooks completed

## 10. Governance boundary

The project identity label may be displayed as a user-configured project attribution. It is not a legal title, cryptographic credential, proof of ownership of Earth, or authority over other people. The system may recommend, simulate, monitor, and execute only within explicitly granted technical permissions and applicable human oversight.

## 11. Initial rollout

Phase A: schemas, validators, deterministic fixtures, provenance contract.
Phase B: connect read-only public feeds with source and freshness metadata.
Phase C: deploy local node services and bounded authenticated replication.
Phase D: add multi-party governance and formal quorum finality.
Phase E: add zkVM/TEE proofs only for deterministic transformations with measurable value.
Phase F: staged operational pilot, restore drills, security review, and measured SLOs.

No phase is marked complete until the repository contains executable implementation and passing tests on the exact commit.
