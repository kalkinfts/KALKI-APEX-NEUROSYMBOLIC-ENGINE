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
 (re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+greater\s+than\s+(?P<n>-?\d+)\b",re.I),">"),
 (re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+at\s+least\s+(?P<n>-?\d+)\b",re.I),">="),
 (re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+be\s+less\s+than\s+(?P<n>-?\d+)\b",re.I),"<"),
 (re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s+must\s+not\s+be\s+negative\b",re.I),">="),
)

def mine_spec_candidates(issue_text:str)->list[dict[str,object]]:
    """Extract narrow numeric constraints; evidence always requires maintainer confirmation."""
    found=[]
    for pattern,op in _PATTERNS:
        for match in pattern.finditer(issue_text):
            value=int(match.groupdict().get("n") or 0)
            found.append(SpecCandidate(f"{match.group('name')} {op} {value}",match.group("name"),op,value,match.group(0)))
    unique={}
    for item in found:
        unique.setdefault((item.symbol,item.operator,item.value),item)
    return [asdict(item) for item in unique.values()]
