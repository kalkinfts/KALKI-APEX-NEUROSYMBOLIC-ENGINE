# KALKI Sovereign Node

The CLI exposes two separate durable-ledger surfaces:

- The original sovereign ledger (`init`, `verify`, `head`).
- The observation-to-verdict PCAS runtime (`pcas-init`, `pcas-verify`, `pcas-head`, `pcas-ingest`).

## PCAS commands

```text
kalki-sovereign-node pcas-init ./state/pcas.redb [epoch]
kalki-sovereign-node pcas-verify ./state/pcas.redb [epoch]
kalki-sovereign-node pcas-head ./state/pcas.redb [epoch]
kalki-sovereign-node pcas-ingest ./state/pcas.redb edge-mu 1000000 payments 000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f 250 false [epoch]
```

The ingest command persists an input frame before evaluating it, then persists an admitted, denied or invalid verdict. Startup recovery verifies the hash chain and deterministically replays input frames; a crash between input and verdict is completed during recovery.

## Default PCAS policy

- Epoch: `1101983`
- Observation window: 60 seconds
- Maximum events per window: 1,024
- Maximum absolute delta: 1,000,000,000,000
- Closed-flow conservation: enabled
- Retained events: 4,096

These defaults are a conservative demonstration policy, not a universal production policy. Deployments must set and pin an invariant specification appropriate to their domain. Changing the spec for an existing ledger is rejected.

## Operational constraints

- Keep the redb file on durable local storage with filesystem backup and restore procedures.
- Do not place private keys, master secrets or API tokens in the ledger or CLI arguments.
- Actor labels are audit metadata, not authentication. The PCAS CLI is a local operator interface and does not replace the signed QUIC peer-ingress path.
- A hash chain proves integrity of the stored sequence, not BFT consensus or truth of observations.
