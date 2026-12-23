# KALKI XDP ingest prefilter

`kalki_ingest_filter.c` is a bounded XDP structural filter for Ethernet, up to two VLAN tags, IPv4 and UDP. It rejects malformed/truncated packets, IPv4 fragments on the ingest path, undersized UDP payloads, and an incorrect fixed epoch domain on the configured UDP port.

It deliberately does **not**:
- authenticate a validator or peer;
- verify Ed25519/FROST signatures;
- validate canonical CBOR;
- enforce per-validator nonce/replay state;
- verify a zkVM receipt;
- establish BFT consensus.

The existing user-space QUIC/application gate remains authoritative. Do not attach this program as a security boundary until it is compiled with the target kernel headers, loaded with verifier logs reviewed, and exercised using malformed-packet tests and kernel selftests. This source is not yet wired into CI or an XDP loader.
