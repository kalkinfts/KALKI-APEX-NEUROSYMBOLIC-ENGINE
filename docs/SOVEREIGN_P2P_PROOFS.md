# Sovereign P2P Repository Proofs

## Intended data path

canonical snapshot -> Merkle commitment -> invariant guest -> zkVM proof ->
versioned public journal -> libp2p GossipSub -> browser proof verification ->
content-addressed blob fetch.

Encrypted peer links do not establish commit validity. The browser verifies
proof and chain continuity before accepting state or fetching patch blobs.

## Implemented in this layer

- Canonical, path-sorted, domain-separated SHA-256 repository Merkle roots.
- Rejection of absolute, traversal, empty-segment, backslash and NUL paths.
- Versioned public transition envelope with invariant and verifier-key hashes.
- Fail-closed verifier interface; no verifier means no state advance.
- Browser light-client gate with an injected proof verifier.
- Tests for ordering, content sensitivity, malformed paths, forks and rejection.

## Not implemented / not claimed

- SP1/RISC Zero guest execution, proof generation or recursive aggregation.
- Production Groth16/STARK verifier in WebAssembly.
- libp2p browser transports, GossipSub, relay bootstrap, WebRTC or WebTransport.
- IPFS/Helia/Bitswap blob retrieval or durable peer discovery.
- Zero-knowledge private pull requests or proof of arbitrary GitHub Actions runs.
- Constant-time verification or a 5-15 ms browser guarantee.

A new peer verifies a trusted checkpoint plus a valid recursive proof of
transition history; it need not download every historical file. The checkpoint
and verification-key digest require authenticated distribution. Recursive
proofs compress verification work but do not make cost independent of circuit,
public inputs, proof system, and implementation.

## Private pull requests

A privacy-preserving PR can prove a narrow statement: the committed private
patch, applied to base root X, satisfies invariant program Y and yields public
commitment Z. This is not equivalent to proving full CI unless tests,
dependencies, toolchain and inputs are executed inside the zkVM. Patch release,
bounty settlement, reviewer access and revocation need separate policy.
