"""Reference helpers for Python Unicode string slicing.

These helpers delegate to Python's own slice semantics. They are test oracles
for future encodings, not an SMT encoding and not a formal proof.
"""

from __future__ import annotations


def normalize_slice(length: int, start: int | None = None,
                    stop: int | None = None, step: int | None = None) -> tuple[int, int, int]:
    """Return the exact normalized (start, stop, step) for a sequence length."""
    if length < 0:
        raise ValueError("length must be non-negative")
    return slice(start, stop, step).indices(length)


def apply_slice(value: str, start: int | None = None,
                stop: int | None = None, step: int | None = None) -> str:
    """Apply Python slicing to a Unicode string without changing code-point semantics."""
    return value[slice(start, stop, step)]
