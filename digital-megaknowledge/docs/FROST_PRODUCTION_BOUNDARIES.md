# FROST production boundaries

The kalki-frost crate uses upstream frost-ristretto255 3.0.0 for the cryptographic
protocol. Each process runs one participant state machine; this is not a
centralized dealer or a threshold-signing simulation.

Mandatory external production integrations:

1. Authenticated consistent broadcast for DKG Round 1. All peers must bind
   the same sender identity to the same package.
2. Mutually authenticated and confidential point-to-point transport for DKG
   Round 2 packages.
3. Binding between transport identities and FROST participant identifiers.
4. Durable DKG session identifiers and transcript hashes to reject replay and
   mixed-session messages.
5. Envelope encryption for long-lived KeyPackage material, preferably with an
   HSM or managed key service. Never log secret packages or signing nonces.
6. A nonce lifecycle that burns a nonce on every attempted/ambiguous signing
   operation. Never restore or reuse a signing nonce.
7. Group public-key verification and explicit epoch activation.
8. A reviewed proactive refresh protocol before claiming proactive secret-share
   refresh. A fresh DKG is not automatically a proactive refresh.

FROST itself does not implement networking. This crate does not supply
mTLS/Noise, durable encrypted key storage, anti-equivocation broadcast, epoch
rotation orchestration, or HSM integration. These remain release blockers
until implemented and independently tested.

A multi-participant test is a cryptographic conformance test only. It is not
evidence of secure distributed transport, BFT liveness, or production
deployment readiness.
