#!/usr/bin/env python3
"""Wait for the isolated KALKI egress control-plane TCP listeners."""
from __future__ import annotations

import socket
import sys
import time

TARGETS = {
    ("172.30.250.10", 9191): "OPA-Envoy authorization",
    ("172.30.250.11", 8081): "Envoy rate-limit service",
    ("172.30.250.12", 6379): "Valkey",
}
deadline = time.monotonic() + 60
pending = dict(TARGETS)

while pending and time.monotonic() < deadline:
    for target, label in list(pending.items()):
        try:
            with socket.create_connection(target, timeout=1):
                del pending[target]
        except OSError:
            pass
    if pending:
        time.sleep(0.5)

if pending:
    for target, label in pending.items():
        print(f"unavailable: {label} at {target[0]}:{target[1]}", file=sys.stderr)
    raise SystemExit(1)

print("KALKI egress control-plane listeners are reachable.")
