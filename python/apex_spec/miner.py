"""Conservative issue-text specification candidate miner."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re


@dataclass(frozen=True)
class SpecCandidate:
    predicate: str
    symbol: str
    operator: str
    value: int
    evidence: str
    confidence: str = "low"
    requires_confirmation: bool = True


_PATTERNS = (
    (
        re.compile(
            r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+greater\s+than\s+(?P<n>-?\d+)\b",
            re.I,
        ),
        ">",
    ),
    (
        re.compile(
            r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+at\s+least\s+(?P<n>-?\d+)\b",
            re.I,
        ),
        ">=",
    ),
    (
        re.compile(
            r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+less\s+than\s+(?P<n>-?\d+)\b",
            re.I,
        ),
        "<",
    ),
    (
        re.compile(
            r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+not\s+be\s+negative\b",
            re.I,
        ),
        ">=",
    ),
)


def mine_spec_candidates(issue_text: str) -> list[dict[str, object]]:
    """Extract narrow numeric constraints; evidence requires maintainer confirmation."""
    found = []
    for pattern, operator in _PATTERNS:
        for match in pattern.finditer(issue_text):
            value = int(match.groupdict().get("n") or 0)
            candidate = SpecCandidate(
                predicate=f"{match.group('name')} {operator} {value}",
                symbol=match.group("name"),
                operator=operator,
                value=value,
                evidence=match.group(0),
            )
            found.append(candidate)

    unique = {}
    for candidate in found:
        key = (candidate.symbol, candidate.operator, candidate.value)
        unique.setdefault(key, candidate)
    return [asdict(candidate) for candidate in unique.values()]
