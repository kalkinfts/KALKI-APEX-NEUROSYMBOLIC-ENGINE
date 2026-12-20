"""Content-addressed append-only state ledger; not a CRDT consensus protocol."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import numpy as np
from numpy.typing import NDArray

@dataclass(frozen=True)
class GalaxyCommit:
    commit_hash: str
    state_hash: str
    parent_hashes: tuple[str, ...]
    branch: str
    step: int
    shape: tuple[int, ...]
    dtype: str

class GoldMerkleLedger:
    """Small deterministic hash-linked ledger for experiment provenance."""
    def __init__(self, branch_name: str) -> None:
        if not branch_name.strip():
            raise ValueError("branch_name must be non-empty")
        self.branch = branch_name
        self.dag: dict[str, GalaxyCommit] = {}
        self.heads: list[str] = []

    @staticmethod
    def _state_hash(weights: NDArray[np.generic]) -> str:
        contiguous = np.ascontiguousarray(weights)
        h = hashlib.sha256()
        h.update(contiguous.dtype.str.encode("ascii"))
        h.update(json.dumps(contiguous.shape).encode("ascii"))
        h.update(contiguous.tobytes())
        return h.hexdigest()

    @staticmethod
    def _commit_hash(state_hash: str, parents: tuple[str, ...], branch: str, step: int) -> str:
        payload_data = {
            "state_hash": state_hash, "parents": list(parents),
            "branch": branch, "step": step,
        }
        payload = json.dumps(
            payload_data, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def commit_state(self, weights: NDArray[np.generic], step: int) -> GalaxyCommit:
        if step < 0:
            raise ValueError("step must be non-negative")
        state = np.asarray(weights)
        if not np.issubdtype(state.dtype, np.number) or not np.isfinite(state).all():
            raise ValueError("weights must be a finite numeric array")
        state_hash = self._state_hash(state)
        parents = tuple(sorted(self.heads))
        digest = self._commit_hash(state_hash, parents, self.branch, step)
        commit = GalaxyCommit(
            digest, state_hash, parents, self.branch, step,
            tuple(state.shape), state.dtype.str,
        )
        self.dag[digest] = commit
        self.heads = [digest]
        return commit

    def import_commit(self, commit: GalaxyCommit) -> None:
        expected = self._commit_hash(
            commit.state_hash, commit.parent_hashes, commit.branch, commit.step,
        )
        if expected != commit.commit_hash:
            raise ValueError("commit hash validation failed")
        self.dag.setdefault(commit.commit_hash, commit)
        if commit.commit_hash not in self.heads:
            self.heads.append(commit.commit_hash)

    def merge_heads(self, commit: GalaxyCommit) -> None:
        """Import a caller-created merge commit; does not merge model weights."""
        self.import_commit(commit)
        self.heads = [commit.commit_hash]
