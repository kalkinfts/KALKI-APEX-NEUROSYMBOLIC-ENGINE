import hashlib
import json

from app.schemas import AllocationRequest


def canonical_payload_bytes(payload: AllocationRequest) -> bytes:
    """Stable UTF-8 representation for payload identity and audit linkage."""
    encoded = json.dumps(
        payload.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return encoded.encode("utf-8")


def payload_sha256(payload: AllocationRequest) -> str:
    return hashlib.sha256(canonical_payload_bytes(payload)).hexdigest()
