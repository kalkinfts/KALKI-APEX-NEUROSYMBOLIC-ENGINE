import pytest

from apex_spec import apply_slice, normalize_slice


@pytest.mark.parametrize(
    ("value", "start", "stop", "step", "expected"),
    [
        ("abcdef", None, None, None, "abcdef"),
        ("abcdef", 1, 5, None, "bcde"),
        ("abcdef", None, None, -1, "fedcba"),
        ("abcdef", -4, -1, None, "cde"),
        ("abcdef", 5, 0, -2, "fdb"),
        ("A🙂éZ", 1, 3, None, "🙂é"),
        ("abcdef", 20, 40, None, ""),
    ],
)
def test_python_slice_reference(value, start, stop, step, expected):
    assert apply_slice(value, start, stop, step) == expected


def test_normalize_slice_matches_builtin():
    for length in range(12):
        for start in (None, -20, -3, 0, 2, 20):
            for stop in (None, -20, -1, 0, 3, 20):
                for step in (None, -3, -1, 1, 2):
                    assert normalize_slice(length, start, stop, step) == slice(
                        start, stop, step
                    ).indices(length)


def test_zero_step_rejected_like_python():
    with pytest.raises(ValueError):
        apply_slice("abc", None, None, 0)
