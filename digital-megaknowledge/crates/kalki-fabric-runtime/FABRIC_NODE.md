# KALKI 01101983 fabric peer

fabric-node is a small executable peer for the existing kalki-fabric-runtime.
It uses the crate's Quinn + rustls TLS 1.3 mutual-authentication path,
Ed25519 certificate binding, signed application frames, bounded replication
budget, and CRC32C WAL. It is a transport/ingress node, not a BFT consensus
daemon or a complete PKI/key-management service.

## Build

From digital-megaknowledge/:

    cargo build -p kalki-fabric-runtime --bin fabric-node --release

## Provisioning

Provision each node out-of-band with:

- a PEM certificate chain and matching PEM private key;
- the issuing CA certificate pinned by the remote peer;
- a 32-byte Ed25519 signing seed in a file containing exactly 64 hex characters;
- the remote peer's 32-byte Ed25519 public key in a file containing exactly 64 hex characters;
- unique peer IDs and an explicitly provisioned active key epoch.

Never commit private key files. The CLI does not generate, rotate, or escrow keys.

## Start a receiving peer

    cargo run -p kalki-fabric-runtime --bin fabric-node --release -- \
      --mode serve --bind 0.0.0.0:7000 \
      --local-peer-id 100 --local-epoch 1 \
      --local-key-hex-file ./node-100.seed.hex \
      --remote-peer-id 200 --remote-epoch 1 \
      --remote-public-key-hex-file ./node-200.pub.hex \
      --certificate-pem ./node-100-chain.pem --private-key-pem ./node-100-key.pem \
      --pinned-ca-pem ./fabric-ca.pem --wal ./node-100-ingress.wal

The server accepts one authenticated peer session and commits every bounded
frame on that connection until the client closes it. Run one server process per
configured remote peer; a multi-peer supervisor and dynamic membership
management remain follow-up work.

## Send one signed frame

    cargo run -p kalki-fabric-runtime --bin fabric-node --release -- \
      --mode send --bind 127.0.0.1:0 --peer 127.0.0.1:7000 \
      --server-name node-100.example \
      --local-peer-id 200 --local-epoch 1 --nonce 1 \
      --local-key-hex-file ./node-200.seed.hex \
      --remote-peer-id 100 --remote-epoch 1 \
      --remote-public-key-hex-file ./node-100.pub.hex \
      --certificate-pem ./node-200-chain.pem --private-key-pem ./node-200-key.pem \
      --pinned-ca-pem ./fabric-ca.pem --payload "event payload"

Use the server certificate's DNS name for --server-name; it must match the
certificate SAN. Nonces must advance monotonically and the predecessor digest
must match the peer's durable chain. The sender chains each frame to the previous signed-frame digest for the
session. The minimal CLI starts each new session at nonce 1 with a zero
predecessor; a durable long-running signer must persist the last nonce and
digest across sessions before reconnecting.

## Merkle anti-entropy API

anti_entropy::send_authenticated_range and
anti_entropy::receive_authenticated_range exchange bounded, canonical MMR
ranges over a QUIC connection that has already passed TLS mutual authentication
and Ed25519 certificate binding. append_authenticated_range verifies every
inclusion proof and contiguous index before appending; durable partial ranges
can resume from the receiver's current MMR length. The caller must source event
payloads from the durable event store and keep MMR leaves aligned with that log.

## Verification

    cargo test -p kalki-fabric-runtime
    cargo clippy -p kalki-fabric-runtime --all-targets -- -D warnings

A successful build/test does not by itself establish multi-host resilience,
production PKI lifecycle, HSM custody, BFT safety, or operational readiness.
