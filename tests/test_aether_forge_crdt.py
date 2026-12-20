import pytest
from apex_spec.aether_forge import ConflictError, Operation, OperationSet, OperationValidationError


def test_join_is_commutative_associative_and_idempotent():
    base = Operation.create("base", 1, (), ("module", "answer"), 40)
    left = Operation.create("left", 1, (base.op_id,), ("module", "left"), 1)
    right = Operation.create("right", 1, (base.op_id,), ("module", "right"), 2)
    a, b = OperationSet([base, left]), OperationSet([base, right])
    assert a.join(b).to_dict() == b.join(a).to_dict()
    assert a.join(a).to_dict() == a.to_dict()
    assert a.join(b).join(a).to_dict() == a.join(b).to_dict()


def test_non_overlapping_ast_paths_materialize():
    left = Operation.create("alice", 1, (), ("fn", "left"), "return 1")
    right = Operation.create("bob", 1, (), ("fn", "right"), "return 2")
    assert OperationSet([left]).join(OperationSet([right])).materialize() == {
        ("fn", "left"): "return 1", ("fn", "right"): "return 2"
    }


def test_concurrent_same_path_writes_are_reported_not_guessed():
    left = Operation.create("alice", 1, (), ("fn", "answer"), "return 1")
    right = Operation.create("bob", 1, (), ("fn", "answer"), "return 2")
    merged = OperationSet([left]).join(OperationSet([right]))
    assert merged.conflicts() == {
        ("fn", "answer"): tuple(sorted((left.op_id, right.op_id)))
    }
    with pytest.raises(ConflictError):
        merged.materialize()


def test_resolution_operation_causally_includes_both_edits():
    left = Operation.create("alice", 1, (), ("fn", "answer"), "return 1")
    right = Operation.create("bob", 1, (), ("fn", "answer"), "return 2")
    resolved = Operation.create("reviewer", 1, (left.op_id, right.op_id),
                                ("fn", "answer"), "return 3")
    merged = OperationSet([left, right, resolved])
    assert merged.conflicts() == {}
    assert merged.materialize() == {("fn", "answer"): "return 3"}


def test_content_hash_detects_tampering():
    op = Operation.create("alice", 1, (), ("module", "x"), 1)
    tampered = Operation(op.op_id, op.actor, op.counter, op.parents,
                         op.path, 2, op.deleted)
    with pytest.raises(OperationValidationError, match="ID"):
        tampered.verify()


def test_missing_parent_is_rejected():
    child = Operation.create("alice", 2, ("0" * 64,), ("module", "x"), 2)
    with pytest.raises(OperationValidationError, match="missing causal parents"):
        OperationSet([child]).validate_causality()


def test_operation_set_round_trip():
    op = Operation.create("alice", 1, (), ("module", "x"), {"value": 7})
    encoded = OperationSet([op]).to_dict()
    assert OperationSet.from_dict(encoded).to_dict() == encoded
