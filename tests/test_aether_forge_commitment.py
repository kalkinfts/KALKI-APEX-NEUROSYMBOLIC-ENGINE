import base64

import pytest

from apex_spec.aether_forge.commitment import (
    CommitmentError,
    PublicTransition,
    repository_root,
    verify_transition,
)


class AcceptOnlyTestProof:
    """Test double only; never use as a production proof verifier."""

    def verify(self, *, proof, public_values, verifying_key_hash):
        return proof == b"test-proof" and public_values == b"test-journal"


def envelope(previous, new):
    return PublicTransition(
        "kalki.zk-transition.v1",
        previous,
        new,
        "1" * 64,
        "2" * 64,
        base64.b64encode(b"test-proof").decode(),
        base64.b64encode(b"test-journal").decode(),
    )


def test_root_is_order_independent_and_content_sensitive():
    a = repository_root({"src/a.rs": b"fn a() {}", "README.md": b"hello"})
    b = repository_root({"README.md": b"hello", "src/a.rs": b"fn a() {}"})
    c = repository_root({"README.md": b"hello", "src/a.rs": b"fn b() {}"})
    assert a == b and a != c


@pytest.mark.parametrize("path", ["../secret", "/absolute", "a//b", "a/./b", "a\\b"])
def test_rejects_noncanonical_paths(path):
    with pytest.raises(CommitmentError):
        repository_root({path: b"x"})


def test_transition_advances_only_after_proof_and_continuity():
    old, new = "a" * 64, "b" * 64
    result = verify_transition(
        envelope(old, new),
        local_head=old,
        verifier=AcceptOnlyTestProof(),
    )
    assert result == new


def test_missing_verifier_fails_closed():
    old = "a" * 64
    with pytest.raises(CommitmentError, match="no production zkVM verifier"):
        verify_transition(envelope(old, "b" * 64), local_head=old, verifier=None)


def test_fork_rejected():
    with pytest.raises(CommitmentError, match="fork or stale"):
        verify_transition(
            envelope("a" * 64, "b" * 64),
            local_head="c" * 64,
            verifier=AcceptOnlyTestProof(),
        )


def test_invalid_proof_rejected():
    old = "a" * 64
    item = envelope(old, "b" * 64)
    bad = PublicTransition(
        **{
            **item.__dict__,
            "proof_b64": base64.b64encode(b"bad").decode(),
        }
    )
    with pytest.raises(CommitmentError, match="zkVM proof rejected"):
        verify_transition(bad, local_head=old, verifier=AcceptOnlyTestProof())
