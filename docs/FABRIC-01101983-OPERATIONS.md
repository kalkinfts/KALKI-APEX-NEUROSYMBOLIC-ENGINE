# FABRIC-01101983 Runtime Operations

## Canonical repository and crate

- Repository: `kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE`
- Rust crate: `crates/fabric-01101983`
- Protocol domain / QUIC ALPN: `01101983`
- Partitioned WAL: `src/wal.rs`
- QUIC transport and server loop: `src/transport.rs`
- Current peer sync adapter: `src/sync.rs`
- OIDC verifier and JWKS cache: `src/oidc.rs`
- HTTPS OIDC endpoint: `src/ingress.rs`
- Deterministic network fault harness: `src/network_sim.rs`

## Authenticated snapshot mode

The production `peer-ingress` binary uses `PartitionedWal::open_authenticated`.
It requires `FABRIC_SNAPSHOT_MAC_KEY_HEX`: exactly 64 hexadecimal characters
representing a 32-byte HMAC-SHA256 key.

Generate a key on the deployment host:

```sh
openssl rand -hex 32
```

Inject the resulting value through the deployment secret manager. Do not commit
it to the repository, place it in an image, or print it in CI logs. Back it up
securely: losing the key makes HMAC-authenticated snapshots unreadable. Rotate
it only through an explicit snapshot re-authentication/migration procedure;
changing the environment value alone will intentionally fail closed.

Authenticated snapshots use schema version 2 and HMAC-SHA256 over the protocol
domain, version, state bytes, and all 16 partition watermarks. The older
`PartitionedWal::open` compatibility API remains integrity-only for legacy
v1 snapshots and tests. It rejects v2 keyed snapshots; production ingress does
not use that compatibility path.

Compaction ordering is:

1. Write the temporary snapshot.
2. `sync_all()` the temporary file.
3. Atomically rename it to the snapshot path.
4. `sync_all()` the parent directory.
5. Truncate each WAL partition and sync it.

A crash during multi-partition truncation is recovered against the committed
snapshot watermarks. Complete bad checksums and sequence discontinuities halt
recovery; only incomplete EOF tails are truncated.

## QUIC peer ingress

Required environment:

- `FABRIC_QUIC_TLS_CERT`: node certificate chain PEM.
- `FABRIC_QUIC_TLS_KEY`: node private key PEM.
- `FABRIC_QUIC_TRUSTED_CA`: trusted CA bundle PEM.
- `FABRIC_AUTHORIZED_PEER_SHA256`: semicolon-separated SHA-256 leaf-certificate pins.
- `FABRIC_WAL_DIR`: durable WAL directory.
- `FABRIC_SNAPSHOT_MAC_KEY_HEX`: 32-byte snapshot HMAC key, hex encoded.
- `FABRIC_QUIC_BIND`: optional bind address; defaults to `0.0.0.0:9443`.

The listener enforces TLS 1.3, mutual certificate validation, the exact
`01101983` ALPN, and the explicit peer fingerprint allowlist.

**Admission boundary:** the present `WalSyncService` persists bounded peer
batches in the quarantine partition as `durably_staged_unverified`. It does
not verify SignedEnvelope signatures or proof DAGs and does not call an
AdmissionEngine. A staged batch is not an admitted event, state transition,
governance action, or authorization to actuate.

## HTTPS OIDC ingress

Required environment:

- `GITHUB_OIDC_ISSUER`: exact expected token issuer.
- `GITHUB_OIDC_AUDIENCE`: expected audience.
- `GITHUB_OIDC_JWKS_URL`: HTTPS JWKS endpoint outside loopback-only tests.
- `FABRIC_ALLOWED_REPOSITORY`: exact repository name.
- `FABRIC_ALLOWED_WORKFLOW_REF`: exact authorized workflow reference.
- `FABRIC_HTTPS_TLS_CERT` and `FABRIC_HTTPS_TLS_KEY`: HTTPS server certificate/key.
- `FABRIC_HTTPS_INGRESS_BIND`: optional bind address; defaults to `0.0.0.0:8443`.

The verifier uses RS256/JWKS validation, issuer/audience/expiry/not-before
checks, repository/workflow policy, bounded artifact input, ETag-aware caching,
and a background refresh task. A workflow identity receipt and computed
artifact digest are not a signed build-provenance attestation.

No old-key grace window is enabled: after a successful JWKS rotation, removed
keys are no longer trusted. Failed refreshes do not extend stale-key validity.

## Verification scope and remaining boundary

- `network_sim.rs` tests deterministic partition link failure/healing and
  conflicting signed events at the same signer/epoch/sequence slot. It is a
  test harness, not a consensus protocol.
- QUIC peer synchronization remains durable untrusted staging. Authenticated
  envelope reorder buffering, proof-DAG admission over the network, and
  deterministic multi-node fork resolution are not implemented.
- Live production CA/HSM provisioning and external GitHub JWKS availability
  remain deployment responsibilities.


## Persistent peer inventory and disk-backed PKI

The peer mesh already provides a versioned JSON PeerAddressBook with atomic
file replacement, file fsync, rename, and parent-directory fsync. Every entry
contains a socket address, TLS server name, and SHA-256 leaf-certificate pin.
The address book is discovery/configuration data only; it does not grant trust
without successful CA validation and the independent certificate pin check.

The QUIC transport already loads a PEM certificate chain, PKCS#8/private-key
PEM, and trusted CA bundle from disk through TlsIdentity. The transport is
TLS 1.3-only and enforces ALPN 01101983. Certificate rotation is performed by
atomically replacing the configured PEM files and recreating the QUIC endpoint;
the current endpoint does not hot-reload certificates in-place. Keep private
keys outside the repository and restrict filesystem permissions. The test-only
rcgen dependency remains under dev-dependencies and is not the production PKI
loader.

## DSSE / SLSA provenance boundary

The dsse module verifies DSSEv1 pre-authentication encoding and Ed25519
signatures from an explicit key-ID-to-public-key trust map. It accepts only an
in-toto Statement v1 with the SLSA provenance v1 predicate, and binds the
subject SHA-256 digest, repository URI, Git commit, and workflow ref to the
separately OIDC-verified WorkflowIdentityReceipt. The builder ID must also
match an explicit allowlist. Only this successful path returns an EvidenceLeaf
marked as verified provenance.

This is a pinned-key DSSE verifier, not a complete Sigstore keyless verifier.
It does not yet validate Fulcio certificate chains, OIDC certificate identity
extensions, Rekor inclusion proofs, or transparency-log checkpoints. Do not
label key-pinned DSSE verification as full Sigstore verification. OIDC alone
continues to produce workflow identity plus an artifact digest, not certified
provenance. Trusted attestor keys and builder IDs must be provisioned out of
band and rotated under a reviewed policy.

## Bounded Wasm execution boundary

The wasm_executor module compiles and runs WebAssembly with Wasmtime fuel
metering, a 2 MiB module-input cap, a 16 MiB linear-memory cap, one instance,
four tables, one memory, and at most 64 host action requests. No WASI, network,
filesystem, clock, or ambient environment imports are linked. The sole host
function accepts an integer action ID only when it maps to a caller-supplied
already-admitted authorization fact; any denied request fails the invocation.

The executor returns a receipt containing the module digest, fuel limit,
return code, and authorized action requests. It does not itself perform a
deployment or mutate production infrastructure. A deployment adapter must
revalidate the admission receipt and authorization state immediately before
performing an external side effect, and must implement idempotency, audit
logging, and rollback policy. Never treat a Wasm return code as governance
approval or as a substitute for admission.
