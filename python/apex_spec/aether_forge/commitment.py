"""Canonical repository commitments and fail-closed proof transition verification."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from typing import Protocol, Mapping
import base64
import re

_HEX_32 = re.compile(r"^[0-9a-f]{64}$")

class CommitmentError(ValueError):
    """Invalid repository tree or transition envelope."""

class ProofVerifier(Protocol):
    def verify(self, *, proof: bytes, public_values: bytes, verifying_key_hash: str) -> bool:
        """Return True only after cryptographic proof verification."""

def _u64(value: int) -> bytes:
    return value.to_bytes(8, "big", signed=False)

def _path_bytes(path: str) -> bytes:
    if not isinstance(path, str) or not path or path.startswith("/"):
        raise CommitmentError("paths must be non-empty relative paths")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts) or "\\" in path or "\x00" in path:
        raise CommitmentError(f"non-canonical repository path: {path!r}")
    return path.encode("utf-8")

def repository_root(files: Mapping[str, bytes]) -> str:
    """Return a path-order-independent, domain-separated SHA-256 Merkle root."""
    if not files:
        return sha256(b"KALKI-REPO-EMPTY-v1").hexdigest()
    leaves: list[bytes] = []
    for path in sorted(files):
        path_raw = _path_bytes(path)
        content = files[path]
        if not isinstance(content, bytes):
            raise CommitmentError("file contents must be bytes")
        leaf = (b"KALKI-REPO-LEAF-v1" + _u64(len(path_raw)) + path_raw
                + _u64(len(content)) + content)
        leaves.append(sha256(leaf).digest())
    while len(leaves) > 1:
        next_level: list[bytes] = []
        for index in range(0, len(leaves), 2):
            left = leaves[index]
            right = leaves[index + 1] if index + 1 < len(leaves) else left
            next_level.append(sha256(b"KALKI-REPO-NODE-v1" + left + right).digest())
        leaves = next_level
    return leaves[0].hex()

@dataclass(frozen=True)
class PublicTransition:
    protocol: str
    previous_root: str
    new_root: str
    invariant_set_hash: str
    verifying_key_hash: str
    proof_b64: str
    public_values_b64: str

    def validate_shape(self) -> None:
        if self.protocol != "kalki.zk-transition.v1":
            raise CommitmentError("unsupported transition protocol")
        for label, value in (
            ("previous_root", self.previous_root), ("new_root", self.new_root),
            ("invariant_set_hash", self.invariant_set_hash),
            ("verifying_key_hash", self.verifying_key_hash),
        ):
            if not isinstance(value, str) or not _HEX_32.fullmatch(value):
                raise CommitmentError(f"{label} must be a 32-byte lowercase hex digest")
        try:
            base64.b64decode(self.proof_b64, validate=True)
            base64.b64decode(self.public_values_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise CommitmentError("proof and public values must be valid base64") from exc

def verify_transition(transition: PublicTransition, *, local_head: str,
                     verifier: ProofVerifier | None) -> str:
    """Verify proof and chain continuity; never advance when verification fails."""
    transition.validate_shape()
    if transition.previous_root != local_head:
        raise CommitmentError("fork or stale transition: previous root mismatch")
    if verifier is None:
        raise CommitmentError("no production zkVM verifier configured; fail closed")
    proof = base64.b64decode(transition.proof_b64, validate=True)
    public_values = base64.b64decode(transition.public_values_b64, validate=True)
    if not verifier.verify(proof=proof, public_values=public_values,
                           verifying_key_hash=transition.verifying_key_hash):
        raise CommitmentError("zkVM proof rejected")
    return transition.new_root
