"""Authenticated, bounded binary wire format for AirPacket experiments.

HMAC-SHA256 provides message authentication, not confidentiality or peer identity
management. Callers must provision keys securely and enforce transport-level TLS/QUIC.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

import numpy as np

from .air import AirPacket

_HEADER = struct.Struct("<4sBQIId")
_MAGIC = b"AGES"
_VERSION = 1
_TAG_BYTES = hashlib.sha256().digest_size
_MIN_KEY_BYTES = 16
_DEFAULT_MAX_BYTES = 64 * 1024 * 1024


class ReplayGuard:
    """Bounded sliding replay window for monotonically increasing packet steps."""

    def __init__(self, window: int = 64) -> None:
        if window <= 0 or window > 4096:
            raise ValueError("window must be between 1 and 4096")
        self.window = window
        self._highest = -1
        self._bitmap = 0

    def accept(self, sequence: int) -> bool:
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
            return False
        if self._highest < 0:
            self._highest = sequence
            self._bitmap = 1
            return True
        if sequence > self._highest:
            shift = sequence - self._highest
            if shift >= self.window:
                self._bitmap = 1
            else:
                mask = (1 << self.window) - 1
                self._bitmap = ((self._bitmap << shift) | 1) & mask
            self._highest = sequence
            return True
        distance = self._highest - sequence
        if distance >= self.window:
            return False
        bit = 1 << distance
        if self._bitmap & bit:
            return False
        self._bitmap |= bit
        return True


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < _MIN_KEY_BYTES:
        raise ValueError("authentication key must be bytes with at least 16 bytes")


def encode_air_packet(packet: AirPacket, key: bytes) -> bytes:
    """Serialize a packet as header + uint32 indices + float16 values + HMAC tag."""
    _validate_key(key)
    if packet.step < 0 or packet.step > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("step is outside the uint64 range")
    if packet.dimension <= 0 or packet.dimension > 0xFFFFFFFF:
        raise ValueError("dimension is outside the uint32 range")
    indices = np.asarray(packet.indices)
    values = np.asarray(packet.values)
    if indices.ndim != 1 or values.ndim != 1 or indices.shape != values.shape:
        raise ValueError("indices and values must be matching one-dimensional arrays")
    if indices.size > packet.dimension:
        raise ValueError("sparse element count exceeds dimension")
    if not np.issubdtype(indices.dtype, np.integer):
        raise ValueError("indices must be integers")
    if np.any(indices < 0) or np.any(indices >= packet.dimension):
        raise ValueError("indices contain out-of-range values")
    if np.unique(indices).size != indices.size:
        raise ValueError("indices must be unique")
    if (
        not np.isfinite(values).all()
        or not np.isfinite(packet.residual_norm)
        or packet.residual_norm < 0
    ):
        raise ValueError(
            "values and residual norm must be finite; residual norm must be non-negative"
        )
    if packet.step < 0:
        raise ValueError("step must be non-negative")

    with np.errstate(over="ignore", invalid="ignore"):
        encoded_values = np.asarray(values, dtype="<f2")
    if not np.isfinite(encoded_values).all():
        raise ValueError("values must be representable as finite float16 numbers")
    header = _HEADER.pack(
        _MAGIC, _VERSION, packet.step, packet.dimension,
        indices.size, float(packet.residual_norm),
    )
    index_bytes = np.asarray(indices, dtype="<u4").tobytes()
    value_bytes = encoded_values.tobytes()
    body = header + index_bytes + value_bytes
    return body + hmac.new(key, body, hashlib.sha256).digest()


def decode_air_packet(
    data: bytes,
    key: bytes,
    *,
    max_dimension: int = 16_777_216,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    replay_guard: ReplayGuard | None = None,
) -> AirPacket:
    """Authenticate, bound, validate, and decode an AirPacket.

    Replay state is advanced only after successful authentication and structural
    validation. A guard should be maintained per authenticated sender/key.
    """
    _validate_key(key)
    if not isinstance(data, bytes) or len(data) < _HEADER.size + _TAG_BYTES:
        raise ValueError("invalid packet length")
    if max_dimension <= 0 or max_bytes < _HEADER.size + _TAG_BYTES:
        raise ValueError("decode limits must be positive")
    if len(data) > max_bytes:
        raise ValueError("packet exceeds configured maximum length")

    body, supplied_tag = data[:-_TAG_BYTES], data[-_TAG_BYTES:]
    expected_tag = hmac.new(key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(supplied_tag, expected_tag):
        raise ValueError("packet authentication failed")

    magic, version, step, dimension, count, residual_norm = _HEADER.unpack_from(body)
    if magic != _MAGIC or version != _VERSION:
        raise ValueError("unsupported packet magic or version")
    if dimension == 0 or dimension > max_dimension:
        raise ValueError("packet dimension exceeds configured limit")
    if count > dimension:
        raise ValueError("sparse element count exceeds dimension")
    expected_length = _HEADER.size + count * (4 + 2)
    if len(body) != expected_length:
        raise ValueError("invalid packet length")
    if not np.isfinite(residual_norm) or residual_norm < 0:
        raise ValueError("invalid residual norm")

    index_start = _HEADER.size
    indices = np.frombuffer(
        body, dtype="<u4", count=count, offset=index_start,
    ).astype(np.int64, copy=True)
    value_start = index_start + count * 4
    values = np.frombuffer(
        body, dtype="<f2", count=count, offset=value_start,
    ).astype(np.float16, copy=True)
    if np.any(indices >= dimension) or np.unique(indices).size != count:
        raise ValueError("invalid sparse indices")
    if not np.isfinite(values).all():
        raise ValueError("packet contains non-finite values")

    if replay_guard is not None and not replay_guard.accept(step):
        raise ValueError("packet replay or stale sequence rejected")
    return AirPacket(step, dimension, indices, values, float(residual_norm))
