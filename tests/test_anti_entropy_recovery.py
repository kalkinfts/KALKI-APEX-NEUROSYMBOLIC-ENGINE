from __future__ import annotations

import json

import pytest

from apex_spec.anti_entropy import (
    AntiEntropyPeer,
    Event,
    ProtocolError,
    deterministic_partition_simulation,
    verify_merkle_inclusion,
)


def make_event(actor: str, seq: int, previous: str, payload: dict[str, object]) -> Event:
    return Event.create(actor=actor, sequence=seq, previous_digest=previous, payload=payload)


def test_duplicate_delivery_is_idempotent() -> None:
    sender = AntiEntropyPeer("MU-EDGE-01")
    event = sender.append("actor-a", {"kind": "observation", "value": 1})
    receiver = AntiEntropyPeer("IN-EDGE-01")

    receiver.apply_batch([event])
    root_after_first_delivery = receiver.state_root
    receiver.apply_batch([event])

    assert receiver.state_root == root_after_first_delivery
    assert receiver.event_count == 1


def test_batch_is_atomic_when_a_sequence_gap_is_present() -> None:
    sender = AntiEntropyPeer("MU-EDGE-01")
    first = sender.append("actor-a", {"n": 1})
    second = sender.append("actor-a", {"n": 2})
    receiver = AntiEntropyPeer("IN-EDGE-01")

    with pytest.raises(ProtocolError, match="SEQUENCE_GAP"):
        receiver.apply_batch([second])

    assert receiver.event_count == 0
    receiver.apply_batch([first, second])
    assert receiver.event_count == 2


def test_forked_actor_sequence_is_quarantined() -> None:
    peer_a = AntiEntropyPeer("MU-EDGE-01")
    peer_b = AntiEntropyPeer("IN-EDGE-01")
    peer_a.append("shared-actor", {"value": "left"})
    peer_b.append("shared-actor", {"value": "right"})

    with pytest.raises(ProtocolError, match="ACTOR_FORK"):
        peer_a.apply_batch([peer_b.events_for_actor("shared-actor")[0]])

    assert peer_a.event_count == 1


def test_export_obeys_event_and_byte_budgets() -> None:
    peer = AntiEntropyPeer("MU-EDGE-01")
    for index in range(5):
        peer.append("actor-a", {"index": index, "payload": "x" * 40})

    batch = peer.export_range("actor-a", 1, 5, max_events=2, max_bytes=4096)
    assert len(batch) == 2
    assert [event.sequence for event in batch] == [1, 2]
    assert sum(len(event.wire_bytes()) for event in batch) <= 4096


def test_snapshot_recovery_preserves_heads_and_root() -> None:
    peer = AntiEntropyPeer("MU-EDGE-01")
    peer.append("actor-a", {"n": 1})
    peer.append("actor-a", {"n": 2})
    snapshot = peer.snapshot()

    recovered = AntiEntropyPeer.restore(snapshot)
    assert recovered.state_root == peer.state_root
    assert recovered.inventory() == peer.inventory()
    assert recovered.event_count == peer.event_count


def test_restore_rejects_tampered_snapshot() -> None:
    peer = AntiEntropyPeer("MU-EDGE-01")
    peer.append("actor-a", {"n": 1})
    snapshot = json.loads(peer.snapshot())
    snapshot["events"][0]["payload"]["n"] = 99

    with pytest.raises(ProtocolError, match="EVENT_INTEGRITY"):
        AntiEntropyPeer.restore(json.dumps(snapshot))


def test_partition_drop_duplicate_reorder_and_restart_converge() -> None:
    result = deterministic_partition_simulation(seed=1983, rounds=80, peer_count=5)
    assert result["converged"] is True
    assert result["all_roots_equal"] is True
    assert result["recovered_peers"] >= 1
    assert result["dropped_frames"] > 0
    assert result["duplicate_frames"] > 0

def test_merkle_inclusion_proof_binds_event_to_snapshot_root() -> None:
    peer = AntiEntropyPeer("MU-EDGE-01")
    events = [peer.append("actor-a", {"n": index}) for index in range(3)]
    target = events[1]
    proof = peer.inclusion_proof(target.digest)

    assert verify_merkle_inclusion(target.digest, proof, peer.state_root) is True
    assert verify_merkle_inclusion(events[0].digest, proof, peer.state_root) is False
    assert verify_merkle_inclusion(target.digest, proof, "0" * 64) is False
    altered = {**proof, "leaf_index": (proof["leaf_index"] + 1) % proof["leaf_count"]}
    assert verify_merkle_inclusion(target.digest, altered, peer.state_root) is False

def test_wire_frame_round_trip_and_noncanonical_encoding_rejection() -> None:
    source = AntiEntropyPeer("SOURCE")
    event = source.append("actor-a", {"value": "canonical"})
    assert Event.from_wire(event.wire_bytes()) == event

    noncanonical = json.dumps(event.body() | {"digest": event.digest}).encode("utf-8")
    with pytest.raises(ProtocolError, match="EVENT_INTEGRITY"):
        Event.from_wire(noncanonical)


def test_merkle_state_root_is_independent_of_event_arrival_order() -> None:
    left = AntiEntropyPeer("LEFT")
    right = AntiEntropyPeer("RIGHT")
    left_a = left.append("actor-a", {"value": "a"})
    left_b = left.append("actor-b", {"value": "b"})
    right.apply_batch([left_b, left_a])

    assert left.state_root == right.state_root

def test_ambiguous_numeric_payloads_and_unknown_wire_fields_are_rejected() -> None:
    with pytest.raises(ProtocolError, match="UNSUPPORTED_CANONICAL_VALUE"):
        Event.create("actor-a", 1, "0" * 64, {"confidence": 0.95})

    peer = AntiEntropyPeer("SOURCE")
    event = peer.append("actor-a", {"value": 7})
    wire = json.loads(event.wire_bytes())
    wire["unrecognized"] = "must-not-be-ignored"
    with pytest.raises(ProtocolError, match="EVENT_SCHEMA"):
        Event.from_wire(json.dumps(wire, sort_keys=True, separators=(",", ":")).encode())

def test_inventory_with_divergent_actor_prefix_is_quarantined() -> None:
    source = AntiEntropyPeer("SOURCE")
    source.append("actor-a", {"n": 1})
    source.append("actor-a", {"n": 2})

    with pytest.raises(ProtocolError, match="ACTOR_FORK"):
        source.missing_ranges({"actor-a": {"seq": 1, "digest": "0" * 64}})
