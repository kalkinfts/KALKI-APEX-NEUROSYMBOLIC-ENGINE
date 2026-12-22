#!/usr/bin/env python3
"""Fail-closed changed-source gate for obvious placeholder security code."""
from __future__ import annotations
import os
import pathlib
import re
import subprocess
import sys

base = os.environ['BASE_REF']
changed = subprocess.check_output(
    ["git", "diff", "--name-only", "--diff-filter=ACMR", f"origin/{base}...HEAD"],
    text=True,
).splitlines()
suffixes = {".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".kt", ".swift", ".c", ".h", ".cpp"}
rules = [
    ("STUB_MARKER", re.compile(r"\b(?:TODO|FIXME|PLACEHOLDER_AUTH|MOCK_SIGNATURE)\b", re.I)),
    ("AUTH_ALWAYS_TRUE", re.compile(r"(?:verify|authorize|authenticate|check_?signature)\w*\s*\([^)]*\)\s*(?::\s*bool\s*)?\{\s*return\s+true\s*;?\s*\}", re.I | re.S)),
    ("EVAL_SINK", re.compile(r"\b(?:eval|new\s+Function)\s*\(", re.I)),
]
violations = []
scanned = 0
for name in changed:
    path = pathlib.Path(name)
    if path.name == "zero_stub_gate.py" or path.suffix not in suffixes or not path.is_file():
        continue
    scanned += 1
    source = path.read_text(encoding="utf-8", errors="replace")
    for rule, pattern in rules:
        if pattern.search(source):
            violations.append(f"{name}: {rule}")
if violations:
    print("\n".join(violations), file=sys.stderr)
    raise SystemExit(1)
print(f"ZERO_STUB_GATE_PASS changed_source_files={scanned}")
