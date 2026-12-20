"""Operation-set CRDT for structured AST edits; conflicts are never guessed away."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Iterable

_ACTOR_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_OP_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_PARENTS = 128
_MAX_PATH_DEPTH = 64


class OperationValidationError(ValueError):
    """Malformed operation or invalid content-addressed identity."""


class ConflictError(ValueError):
    """Concurrent operations target the same AST path."""
    def __init__(self, conflicts: dict[tuple[str, ...], tuple[str, ...]]) -> None:
        self.conflicts = conflicts
        super().__init__("unresolved concurrent AST edits: " + "; ".join(
            f"{'/'.join(path)}: {', '.join(ids)}"
            for path, ids in sorted(conflicts.items())
        ))


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise OperationValidationError("values must be finite JSON data") from exc


@dataclass(frozen=True, slots=True)
class Operation:
    """One immutable AST-path replacement or deletion."""
    op_id: str
    actor: str
    counter: int
    parents: tuple[str, ...]
    path: tuple[str, ...]
    value: Any = None
    deleted: bool = False

    @staticmethod
    def _body(actor, counter, parents, path, value, deleted):
        return {"actor": actor, "counter": counter, "parents": list(parents),
                "path": list(path), "value": value, "deleted": deleted}

    @classmethod
    def create(cls, actor: str, counter: int, parents: Iterable[str],
               path: Iterable[str], value: Any = None,
               deleted: bool = False) -> "Operation":
        parent_ids = tuple(sorted(set(parents)))
        path_parts = tuple(path)
        cls._validate_fields(actor, counter, parent_ids, path_parts, value, deleted)
        body = cls._body(actor, counter, parent_ids, path_parts, value, deleted)
        return cls(hashlib.sha256(_canonical(body)).hexdigest(), actor, counter,
                   parent_ids, path_parts, value, deleted)

    @staticmethod
    def _validate_fields(actor, counter, parents, path, value, deleted):
        if not isinstance(actor, str) or not _ACTOR_RE.fullmatch(actor):
            raise OperationValidationError("actor must be 1-64 safe ASCII characters")
        if not isinstance(counter, int) or isinstance(counter, bool) or counter < 1:
            raise OperationValidationError("counter must be a positive integer")
        if len(parents) > _MAX_PARENTS or any(
            not isinstance(item, str) or not _OP_ID_RE.fullmatch(item) for item in parents
        ):
            raise OperationValidationError("invalid or excessive causal parent IDs")
        if not path or len(path) > _MAX_PATH_DEPTH or any(
            not isinstance(part, str) or not part or len(part) > 256 for part in path
        ):
            raise OperationValidationError("invalid AST path")
        if not isinstance(deleted, bool) or (deleted and value is not None):
            raise OperationValidationError("deletions must have deleted=true and null value")
        _canonical(value)

    def verify(self) -> None:
        self._validate_fields(self.actor, self.counter, self.parents,
                              self.path, self.value, self.deleted)
        body = self._body(self.actor, self.counter, self.parents,
                          self.path, self.value, self.deleted)
        expected = hashlib.sha256(_canonical(body)).hexdigest()
        if not _OP_ID_RE.fullmatch(self.op_id) or self.op_id != expected:
            raise OperationValidationError("operation ID does not match content")

    def to_dict(self) -> dict[str, Any]:
        self.verify()
        return {**self._body(self.actor, self.counter, self.parents,
                             self.path, self.value, self.deleted), "op_id": self.op_id}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Operation":
        if not isinstance(data, dict):
            raise OperationValidationError("operation must be an object")
        try:
            op = cls(data["op_id"], data["actor"], data["counter"],
                     tuple(data["parents"]), tuple(data["path"]),
                     data.get("value"), data.get("deleted", False))
        except (KeyError, TypeError) as exc:
            raise OperationValidationError("missing operation fields") from exc
        op.verify()
        return op


class OperationSet:
    """Grow-only set of immutable edits with deterministic causal materialization."""
    def __init__(self, operations: Iterable[Operation] = ()) -> None:
        self._operations: dict[str, Operation] = {}
        for operation in operations:
            self.add(operation)

    @property
    def operations(self) -> tuple[Operation, ...]:
        return tuple(self._operations[key] for key in sorted(self._operations))

    def add(self, operation: Operation) -> None:
        operation.verify()
        old = self._operations.get(operation.op_id)
        if old is not None and old != operation:
            raise OperationValidationError("same operation ID has different content")
        self._operations[operation.op_id] = operation

    def join(self, other: "OperationSet") -> "OperationSet":
        """Set-union join; validates all causal dependencies."""
        merged = OperationSet(self.operations)
        for operation in other.operations:
            merged.add(operation)
        merged.validate_causality()
        return merged

    def validate_causality(self) -> None:
        for op in self._operations.values():
            if set(op.parents) - self._operations.keys():
                raise OperationValidationError(f"operation {op.op_id} has missing causal parents")
        visiting: set[str] = set()
        visited: set[str] = set()
        def visit(op_id: str) -> None:
            if op_id in visiting:
                raise OperationValidationError("causal dependency cycle detected")
            if op_id in visited:
                return
            visiting.add(op_id)
            for parent in self._operations[op_id].parents:
                visit(parent)
            visiting.remove(op_id)
            visited.add(op_id)
        for op_id in sorted(self._operations):
            visit(op_id)

    def _ancestors(self, op_id: str) -> set[str]:
        result: set[str] = set()
        pending = list(self._operations[op_id].parents)
        while pending:
            parent = pending.pop()
            if parent not in result:
                result.add(parent)
                pending.extend(self._operations[parent].parents)
        return result

    def conflicts(self) -> dict[tuple[str, ...], tuple[str, ...]]:
        self.validate_causality()
        by_path: dict[tuple[str, ...], list[Operation]] = {}
        for op in self._operations.values():
            by_path.setdefault(op.path, []).append(op)
        found = {}
        for path, edits in by_path.items():
            maximal = [op.op_id for op in edits if not any(
                op.op_id in self._ancestors(other.op_id)
                for other in edits if other.op_id != op.op_id
            )]
            if len(maximal) > 1:
                found[path] = tuple(sorted(maximal))
        return dict(sorted(found.items()))

    def materialize(self) -> dict[tuple[str, ...], Any]:
        """Return unambiguous path values; never silently pick a concurrent winner."""
        conflicts = self.conflicts()
        if conflicts:
            raise ConflictError(conflicts)
        by_path: dict[tuple[str, ...], list[Operation]] = {}
        for op in self._operations.values():
            by_path.setdefault(op.path, []).append(op)
        state = {}
        for path, edits in sorted(by_path.items()):
            maximal = [op for op in edits if not any(
                op.op_id in self._ancestors(other.op_id)
                for other in edits if other.op_id != op.op_id
            )]
            winner = maximal[0]
            if not winner.deleted:
                state[path] = winner.value
        return state

    def to_dict(self) -> dict[str, Any]:
        self.validate_causality()
        return {"schema": "aether-forge-opset/v1",
                "operations": [op.to_dict() for op in self.operations]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OperationSet":
        if data.get("schema") != "aether-forge-opset/v1":
            raise OperationValidationError("unsupported operation-set schema")
        result = cls(Operation.from_dict(item) for item in data.get("operations", []))
        result.validate_causality()
        return result
