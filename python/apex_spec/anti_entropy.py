"""Deterministic anti-entropy reference model for KALKI:01101983.

This module is a protocol model and recovery simulator, not a network transport,
signature verifier, or durable database. Production adapters must authenticate
the peer/session and verify Ed25519 event signatures before calling apply_batch.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from typing import Any, Iterable


PROTOCOL = "01101983"
DOMAIN = b"KALKI:01101983:ANTI-ENTROPY:V1:"
MAX_ACTOR_BYTES = 256
MAX_PAYLOAD_BYTES = 1_048_576


class ProtocolError(ValueError):
    """A malformed, unauthorized-by-policy, or causally invalid protocol message."""


def _validate_json_value(value: Any) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > (2**53 - 1):
            raise ProtocolError("INTEGER_OUT_OF_CANONICAL_RANGE")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ProtocolError("NON_STRING_OBJECT_KEY")
        for item in value.values():
            _validate_json_value(item)
        return
    raise ProtocolError("UNSUPPORTED_CANONICAL_VALUE")


def _canonical(value: Any) -> bytes:
    _validate_json_value(value)
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ProtocolError("NON_CANONICAL_PAYLOAD") from exc


def _hash(domain: bytes, data: bytes) -> str:
    return hashlib.sha256(domain + data).hexdigest()


def _genesis(actor: str) -> str:
    return _hash(DOMAIN + b"ACTOR-GENESIS:", actor.encode("utf-8"))


@dataclass(frozen=True, slots=True)
class Event:
    actor: str
    sequence: int
    previous_digest: str
    payload: dict[str, Any]
    digest: str

    @classmethod
    def create(
        cls, actor: str, sequence: int, previous_digest: str, payload: dict[str, Any]
    ) -> "Event":
        _validate_actor(actor)
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ProtocolError("INVALID_SEQUENCE")
        if not _is_digest(previous_digest):
            raise ProtocolError("INVALID_PREVIOUS_DIGEST")
        if not isinstance(payload, dict):
            raise ProtocolError("PAYLOAD_MUST_BE_OBJECT")
        payload_bytes = _canonical(payload)
        if len(payload_bytes) > MAX_PAYLOAD_BYTES:
            raise ProtocolError("PAYLOAD_TOO_LARGE")
        body = {
            "proto": PROTOCOL,
            "actor": actor,
            "seq": sequence,
            "prev": previous_digest,
            "payload": payload,
        }
        digest = _hash(DOMAIN + b"EVENT:", _canonical(body))
        return cls(actor, sequence, previous_digest, payload, digest)

    def body(self) -> dict[str, Any]:
        return {
            "proto": PROTOCOL,
            "actor": self.actor,
            "seq": self.sequence,
            "prev": self.previous_digest,
            "payload": self.payload,
        }

    def wire_bytes(self) -> bytes:
        return _canonical({**self.body(), "digest": self.digest})

    @classmethod
    def from_wire(cls, raw: bytes) -> "Event":
        if len(raw) > MAX_PAYLOAD_BYTES + 4096:
            raise ProtocolError("FRAME_TOO_LARGE")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("INVALID_FRAME_JSON") from exc
        expected_fields = {"proto", "actor", "seq", "prev", "payload", "digest"}
        if not isinstance(value, dict) or set(value) != expected_fields:
            raise ProtocolError("EVENT_SCHEMA")
        if value.get("proto") != PROTOCOL:
            raise ProtocolError("BAD_PROTOCOL_TAG")
        event = cls.create(
            value.get("actor"),
            value.get("seq"),
            value.get("prev"),
            value.get("payload"),
        )
        if value.get("digest") != event.digest or _canonical(value) != raw:
            raise ProtocolError("EVENT_INTEGRITY")
        return event


def _validate_actor(actor: Any) -> None:
    if not isinstance(actor, str) or not actor or len(actor.encode("utf-8")) > MAX_ACTOR_BYTES:
        raise ProtocolError("INVALID_ACTOR")


def _is_digest(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _merkle_levels(digests: Iterable[str]) -> tuple[list[str], list[list[str]]]:
    leaves = sorted(digests)
    if not leaves:
        return leaves, []
    level = [_hash(DOMAIN + b"LEAF:", bytes.fromhex(item)) for item in leaves]
    levels = [level]
    while len(level) > 1:
        padded = level + ([level[-1]] if len(level) % 2 else [])
        level = [
            _hash(
                DOMAIN + b"NODE:",
                bytes.fromhex(padded[index]) + bytes.fromhex(padded[index + 1]),
            )
            for index in range(0, len(padded), 2)
        ]
        levels.append(level)
    return leaves, levels


def _merkle_root(digests: Iterable[str]) -> str:
    leaves, levels = _merkle_levels(digests)
    top = bytes.fromhex(levels[-1][0]) if levels else b""
    return _hash(DOMAIN + b"ROOT:", len(leaves).to_bytes(8, "big") + top)


def verify_merkle_inclusion(
    event_digest: str, proof: dict[str, Any], expected_root: str
) -> bool:
    if not _is_digest(event_digest) or not _is_digest(expected_root):
        return False
    if not isinstance(proof, dict):
        return False
    leaf_count = proof.get("leaf_count")
    leaf_index = proof.get("leaf_index")
    siblings = proof.get("siblings")
    if (
        not isinstance(leaf_count, int)
        or isinstance(leaf_count, bool)
        or leaf_count < 1
        or not isinstance(leaf_index, int)
        or isinstance(leaf_index, bool)
        or not 0 <= leaf_index < leaf_count
        or not isinstance(siblings, list)
    ):
        return False
    expected_levels = 0
    remaining = leaf_count
    while remaining > 1:
        expected_levels += 1
        remaining = (remaining + 1) // 2
    if len(siblings) != expected_levels:
        return False
    current = _hash(DOMAIN + b"LEAF:", bytes.fromhex(event_digest))
    width = leaf_count
    index = leaf_index
    for item in siblings:
        if not isinstance(item, dict) or not _is_digest(item.get("hash")):
            return False
        expected_left = index % 2 == 1
        if item.get("sibling_is_left") is not expected_left:
            return False
        sibling = bytes.fromhex(item["hash"])
        current_bytes = bytes.fromhex(current)
        if width % 2 and index == width - 1 and sibling != current_bytes:
            return False
        pair = sibling + current_bytes if expected_left else current_bytes + sibling
        current = _hash(DOMAIN + b"NODE:", pair)
        index //= 2
        width = (width + 1) // 2
    if width != 1 or index != 0:
        return False
    root_bytes = leaf_count.to_bytes(8, "big")
    return _hash(DOMAIN + b"ROOT:", root_bytes + bytes.fromhex(current)) == expected_root


class AntiEntropyPeer:
    """In-memory deterministic peer model; storage and transport are adapter boundaries."""

    def __init__(self, peer_id: str):
        if not isinstance(peer_id, str) or not peer_id:
            raise ProtocolError("INVALID_PEER_ID")
        self.peer_id = peer_id
        self._events: dict[str, Event] = {}
        self._by_actor_seq: dict[tuple[str, int], str] = {}
        self._heads: dict[str, tuple[int, str]] = {}

    @property
    def event_count(self) -> int:
        return len(self._events)

    @property
    def state_root(self) -> str:
        return _merkle_root(self._events)

    def events_for_actor(self, actor: str) -> list[Event]:
        return sorted(
            (event for event in self._events.values() if event.actor == actor),
            key=lambda event: event.sequence,
        )

    def append(self, actor: str, payload: dict[str, Any]) -> Event:
        _validate_actor(actor)
        last_sequence, last_digest = self._heads.get(actor, (0, _genesis(actor)))
        event = Event.create(actor, last_sequence + 1, last_digest, payload)
        self.apply_batch([event])
        return event

    def inclusion_proof(self, event_digest: str) -> dict[str, Any]:
        if event_digest not in self._events:
            raise ProtocolError("EVENT_NOT_IN_SNAPSHOT")
        leaves, levels = _merkle_levels(self._events)
        index = leaves.index(event_digest)
        leaf_index = index
        proof: list[dict[str, Any]] = []
        for level in levels[:-1]:
            sibling_index = index ^ 1
            if sibling_index >= len(level):
                sibling_index = index
            proof.append({
                "hash": level[sibling_index],
                "sibling_is_left": sibling_index < index,
            })
            index //= 2
        return {"leaf_count": len(leaves), "leaf_index": leaf_index, "siblings": proof}

    def inventory(self) -> dict[str, dict[str, Any]]:
        return {
            actor: {"seq": sequence, "digest": digest}
            for actor, (sequence, digest) in sorted(self._heads.items())
        }

    def missing_ranges(
        self, remote_inventory: dict[str, dict[str, Any]], max_events: int = 128
    ) -> list[dict[str, Any]]:
        if not 1 <= max_events <= 4096:
            raise ProtocolError("INVALID_EVENT_BUDGET")
        requests: list[dict[str, Any]] = []
        for actor, (local_seq, _) in sorted(self._heads.items()):
            remote = remote_inventory.get(actor, {"seq": 0, "digest": _genesis(actor)})
            remote_seq = remote.get("seq", 0)
            if not isinstance(remote_seq, int) or isinstance(remote_seq, bool) or remote_seq < 0:
                raise ProtocolError("INVALID_INVENTORY_SEQUENCE")
            if remote_seq > local_seq:
                continue
            if remote_seq == 0:
                expected_remote_digest = _genesis(actor)
            else:
                expected_remote_digest = self._by_actor_seq.get((actor, remote_seq))
            if expected_remote_digest is None or remote.get("digest") != expected_remote_digest:
                raise ProtocolError("ACTOR_FORK")
            if remote_seq < local_seq:
                requests.append({
                    "actor": actor,
                    "from": remote_seq + 1,
                    "through": min(local_seq, remote_seq + max_events),
                })
        return requests

    def export_range(
        self,
        actor: str,
        first: int,
        last: int,
        *,
        max_events: int = 128,
        max_bytes: int = 1_048_576,
    ) -> list[Event]:
        if first < 1 or last < first or max_events < 1 or max_bytes < 1:
            raise ProtocolError("INVALID_SYNC_RANGE")
        if last - first + 1 > max_events:
            last = first + max_events - 1
        events = self.events_for_actor(actor)
        selected = [event for event in events if first <= event.sequence <= last]
        if len(selected) != (last - first + 1):
            raise ProtocolError("RANGE_NOT_AVAILABLE")
        output: list[Event] = []
        used = 0
        for event in selected:
            size = len(event.wire_bytes())
            if size > max_bytes and not output:
                raise ProtocolError("FRAME_EXCEEDS_BYTE_BUDGET")
            if used + size > max_bytes:
                break
            output.append(event)
            used += size
        return output

    def apply_batch(self, batch: Iterable[Event]) -> str:
        incoming = list(batch)
        if len(incoming) > 4096:
            raise ProtocolError("BATCH_EVENT_LIMIT")
        # Validate the complete candidate state before mutating the live peer.
        events = dict(self._events)
        by_actor_seq = dict(self._by_actor_seq)
        heads = dict(self._heads)
        for event in sorted(incoming, key=lambda item: (item.actor, item.sequence, item.digest)):
            recreated = Event.create(
                event.actor, event.sequence, event.previous_digest, event.payload
            )
            if recreated.digest != event.digest:
                raise ProtocolError("EVENT_INTEGRITY")
            key = (event.actor, event.sequence)
            known = by_actor_seq.get(key)
            if known is not None:
                if known != event.digest:
                    raise ProtocolError("ACTOR_FORK")
                continue
            last_sequence, last_digest = heads.get(event.actor, (0, _genesis(event.actor)))
            if event.sequence != last_sequence + 1:
                raise ProtocolError("SEQUENCE_GAP")
            if event.previous_digest != last_digest:
                raise ProtocolError("PREVIOUS_DIGEST_MISMATCH")
            events[event.digest] = event
            by_actor_seq[key] = event.digest
            heads[event.actor] = (event.sequence, event.digest)
        self._events = events
        self._by_actor_seq = by_actor_seq
        self._heads = heads
        return self.state_root

    def snapshot(self) -> str:
        value = {
            "proto": PROTOCOL,
            "peer_id": self.peer_id,
            "events": [
                {
                    "actor": event.actor,
                    "seq": event.sequence,
                    "prev": event.previous_digest,
                    "payload": event.payload,
                    "digest": event.digest,
                }
                for event in sorted(
                    self._events.values(), key=lambda item: (item.actor, item.sequence)
                )
            ],
            "root": self.state_root,
        }
        return _canonical(value).decode("utf-8")

    @classmethod
    def restore(cls, snapshot: str) -> "AntiEntropyPeer":
        try:
            value = json.loads(snapshot)
            if value.get("proto") != PROTOCOL or not isinstance(value.get("events"), list):
                raise ProtocolError("SNAPSHOT_SCHEMA")
            peer = cls(value["peer_id"])
            decoded = [
                Event.from_wire(_canonical({
                    "proto": PROTOCOL,
                    "actor": item["actor"],
                    "seq": item["seq"],
                    "prev": item["prev"],
                    "payload": item["payload"],
                    "digest": item["digest"],
                }))
                for item in value["events"]
            ]
            peer.apply_batch(decoded)
            if value.get("root") != peer.state_root:
                raise ProtocolError("SNAPSHOT_INTEGRITY")
            return peer
        except ProtocolError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ProtocolError("SNAPSHOT_SCHEMA") from exc


def _sync_round(
    peers: list[AntiEntropyPeer],
    *,
    rng: random.Random,
    drop_rate: float,
    duplicate_rate: float,
    max_events: int,
) -> tuple[int, int]:
    dropped = 0
    duplicated = 0
    for source_index, source in enumerate(peers):
        for target_index, target in enumerate(peers):
            if source_index == target_index:
                continue
            requests = source.missing_ranges(target.inventory(), max_events=max_events)
            for request in requests:
                batch = source.export_range(
                    request["actor"], request["from"], request["through"],
                    max_events=max_events,
                )
                # A frame loss is recovered by the next inventory/request round.
                delivered: list[Event] = []
                for event in batch:
                    if rng.random() < drop_rate:
                        dropped += 1
                    else:
                        delivered.append(event)
                        if rng.random() < duplicate_rate:
                            delivered.append(event)
                            duplicated += 1
                rng.shuffle(delivered)
                # The receiver accepts a batch atomically; if a gap remains, retry next round.
                try:
                    target.apply_batch(delivered)
                except ProtocolError as exc:
                    if str(exc) not in {"SEQUENCE_GAP", "PREVIOUS_DIGEST_MISMATCH"}:
                        raise
    return dropped, duplicated


def deterministic_partition_simulation(
    *, seed: int = 1983, rounds: int = 80, peer_count: int = 5
) -> dict[str, Any]:
    if peer_count < 3 or peer_count > 16 or rounds < 1:
        raise ProtocolError("INVALID_SIMULATION_BOUNDS")
    rng = random.Random(seed)
    peers = [AntiEntropyPeer(f"EDGE-{index:02d}") for index in range(peer_count)]
    for actor_index in range(peer_count):
        peers[actor_index].append(
            f"actor-{actor_index}", {"origin": actor_index, "event": 1}
        )
    # Isolated partitions accumulate independent actor streams.
    groups = [peers[::2], peers[1::2]]
    for group in groups:
        for peer in group:
            for step in range(3):
                peer.append(
                    f"local-{peer.peer_id}",
                    {"step": step, "seed": seed},
                )
    dropped = 0
    duplicated = 0
    recovered = 0
    # Partition phase: peers only sync within their partition.
    for _ in range(max(1, rounds // 3)):
        for group in groups:
            d, u = _sync_round(
                group, rng=rng, drop_rate=0.12, duplicate_rate=0.25, max_events=3
            )
            dropped += d
            duplicated += u
    # Crash/restart at least one peer from its verified snapshot.
    recovered_peer = AntiEntropyPeer.restore(peers[0].snapshot())
    peers[0] = recovered_peer
    recovered += 1
    # Heal partition: all peers exchange bounded inventories and ranges.
    for _ in range(rounds):
        d, u = _sync_round(
            peers, rng=rng, drop_rate=0.04, duplicate_rate=0.2, max_events=4
        )
        dropped += d
        duplicated += u
    roots = {peer.state_root for peer in peers}
    return {
        "converged": len(roots) == 1,
        "all_roots_equal": len(roots) == 1,
        "roots": sorted(roots),
        "event_counts": [peer.event_count for peer in peers],
        "recovered_peers": recovered,
        "dropped_frames": dropped,
        "duplicate_frames": duplicated,
        "rounds": rounds,
        "peer_count": peer_count,
    }
