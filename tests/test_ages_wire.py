import numpy as np
import pytest

from apex_spec.ages import AirFountainEngine
from apex_spec.ages.wire import ReplayGuard, decode_air_packet, encode_air_packet


def make_packet(step=7):
    engine = AirFountainEngine(16, density=0.25)
    return engine.compress(np.linspace(-2, 2, 16, dtype=np.float32), step)


def test_wire_round_trip_preserves_packet():
    packet = make_packet()
    encoded = encode_air_packet(packet, b"0123456789abcdef-secret")
    decoded = decode_air_packet(encoded, b"0123456789abcdef-secret")
    assert decoded.step == packet.step
    assert decoded.dimension == packet.dimension
    np.testing.assert_array_equal(decoded.indices, np.sort(packet.indices))
    np.testing.assert_array_equal(
        decoded.values, packet.values[np.argsort(packet.indices, kind="stable")]
    )


def test_wire_rejects_wrong_authentication_key():
    encoded = encode_air_packet(make_packet(), b"0123456789abcdef-secret")
    with pytest.raises(ValueError, match="authentication"):
        decode_air_packet(encoded, b"abcdef0123456789-other")


def test_wire_rejects_tampering():
    encoded = bytearray(encode_air_packet(make_packet(), b"0123456789abcdef-secret"))
    encoded[-1] ^= 0x01
    with pytest.raises(ValueError, match="authentication"):
        decode_air_packet(bytes(encoded), b"0123456789abcdef-secret")


def test_wire_rejects_truncation_and_oversized_dimensions():
    encoded = encode_air_packet(make_packet(), b"0123456789abcdef-secret")
    with pytest.raises(ValueError, match="authentication|length"):
        decode_air_packet(encoded[:-1], b"0123456789abcdef-secret")
    with pytest.raises(ValueError, match="dimension"):
        decode_air_packet(encoded, b"0123456789abcdef-secret", max_dimension=8)


def test_replay_guard_accepts_bounded_reordering_and_rejects_duplicates():
    guard = ReplayGuard(window=8)
    assert guard.accept(10)
    assert guard.accept(8)
    assert not guard.accept(10)
    assert not guard.accept(1)
    assert guard.accept(11)
    assert not guard.accept(8)


def test_decode_applies_replay_guard_only_after_authentication():
    key = b"0123456789abcdef-secret"
    packet = make_packet()
    encoded = encode_air_packet(packet, key)
    guard = ReplayGuard(window=8)
    assert decode_air_packet(encoded, key, replay_guard=guard).step == 7
    with pytest.raises(ValueError, match="replay"):
        decode_air_packet(encoded, key, replay_guard=guard)


def test_wire_rejects_values_not_representable_as_float16():
    from dataclasses import replace

    packet = make_packet()
    invalid = replace(packet, values=np.full(packet.values.shape, 1e10, dtype=np.float64))
    with pytest.raises(ValueError, match="float16"):
        encode_air_packet(invalid, b"0123456789abcdef-secret")


def test_compact_wire_delta_codes_indices_and_reorders_values_together():
    engine = AirFountainEngine(1_000_000, density=0.000006)
    gradient = np.zeros(1_000_000, dtype=np.float32)
    gradient[[3, 4, 5, 1000, 1001, 900000]] = [1, -2, 3, 4, -5, 6]
    packet = engine.compress(gradient, 99)
    key = b"0123456789abcdef-secret"
    encoded = encode_air_packet(packet, key)
    decoded = decode_air_packet(encoded, key)
    np.testing.assert_array_equal(engine.decompress(decoded), engine.decompress(packet))
    # Six delta-coded indices plus six float16 values are materially smaller
    # than six uint32 indices plus six float16 values.
    assert len(encoded) < 24 + packet.indices.size * 6 + 32


def test_compact_wire_rejects_noncanonical_varint():
    import hashlib
    import hmac
    from apex_spec.ages.wire import _HEADER

    key = b"0123456789abcdef-secret"
    encoded = encode_air_packet(make_packet(), key)
    body = bytearray(encoded[:-32])
    body[_HEADER.size:_HEADER.size + 1] = bytes([body[_HEADER.size] | 0x80, 0])
    malformed = bytes(body) + hmac.new(key, body, hashlib.sha256).digest()
    with pytest.raises(ValueError, match="canonical"):
        decode_air_packet(malformed, key)


def test_legacy_v1_wire_frames_remain_decodable():
    import hashlib
    import hmac
    from apex_spec.ages.wire import _HEADER

    key = b"0123456789abcdef-secret"
    packet = make_packet()
    body = _HEADER.pack(
        b"AGES", 1, packet.step, packet.dimension,
        packet.indices.size, float(packet.residual_norm),
    )
    body += np.asarray(packet.indices, dtype="<u4").tobytes()
    body += np.asarray(packet.values, dtype="<f2").tobytes()
    encoded = body + hmac.new(key, body, hashlib.sha256).digest()
    decoded = decode_air_packet(encoded, key)
    np.testing.assert_array_equal(decoded.indices, packet.indices)
    np.testing.assert_array_equal(decoded.values, packet.values)


def test_encoder_falls_back_when_delta_varints_expand_indices():
    from dataclasses import replace
    from apex_spec.ages.wire import _HEADER

    packet = make_packet()
    packet = replace(
        packet,
        dimension=4_000_000_000,
        indices=np.array([0, 1_000_000_000, 2_000_000_000, 3_000_000_000], dtype=np.int64),
        values=np.array([1.0, -1.0, 0.5, -0.5], dtype=np.float16),
    )
    encoded = encode_air_packet(packet, b"0123456789abcdef-secret")
    assert _HEADER.unpack_from(encoded)[1] == 1
    decoded = decode_air_packet(
        encoded, b"0123456789abcdef-secret", max_dimension=4_000_000_000
    )
    np.testing.assert_array_equal(decoded.indices, packet.indices)
    np.testing.assert_array_equal(decoded.values, packet.values)
