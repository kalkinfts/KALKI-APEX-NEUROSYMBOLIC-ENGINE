#!/usr/bin/env python3
"""Mint a short-lived, host-scoped KALKI egress JWT. Private key stays on the host."""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import stat
import subprocess
import tempfile
import sys
import time
import uuid
from pathlib import Path

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
ALLOWED_PORTS = {443}
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,199}$")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--host", action="append", required=True, help="Exact DNS hostname; repeat for multiple hosts.")
    parser.add_argument("--method", action="append", default=None, help="Allowed HTTP method; repeat as needed.")
    parser.add_argument("--port", action="append", type=int, default=None, help="Allowed destination port (443 only).")
    parser.add_argument("--kid", default="kalki-egress-01")
    parser.add_argument("--ttl", type=int, default=300, help="Token lifetime in seconds, maximum 900.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        tenant_uuid = str(uuid.UUID(args.tenant))
    except ValueError as exc:
        raise SystemExit("tenant must be a UUID") from exc
    if tenant_uuid != args.tenant.lower():
        raise SystemExit("tenant UUID must use canonical hyphenated form")
    if not IDEMPOTENCY_RE.fullmatch(args.subject):
        raise SystemExit("subject must be a 16-200 character idempotency key")
    if not args.kid or len(args.kid) > 128:
        raise SystemExit("kid must be a 1-128 character key identifier")
    if not 30 <= args.ttl <= 900:
        raise SystemExit("ttl must be between 30 and 900 seconds")

    hosts = sorted({host.lower().rstrip(".") for host in args.host})
    for host in hosts:
        labels = host.split(".")
        valid_labels = len(labels) >= 2 and all(
            len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
        if (
            not valid_labels
            or host == "localhost"
            or host.endswith((".local", ".internal", ".localhost"))
            or any(ch in host for ch in "\\/@:#")
        ):
            raise SystemExit(f"invalid public DNS hostname: {host}")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise SystemExit("IP literals are not permitted; use exact DNS hostnames")

    methods = sorted(set(args.method or ["GET"]))
    if not methods or not set(methods) <= ALLOWED_METHODS:
        raise SystemExit(f"methods must be a subset of {sorted(ALLOWED_METHODS)}")
    ports = sorted(set(args.port or [443]))
    if not ports or not set(ports) <= ALLOWED_PORTS:
        raise SystemExit("only HTTPS port 443 is permitted")

    key_stat = args.private_key.stat()
    if stat.S_IMODE(key_stat.st_mode) & 0o077:
        raise SystemExit("private key permissions must be 0600 or stricter")

    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "JWT", "kid": args.kid}
    claims = {
        "iss": "kalki-execution",
        "aud": "kalki-egress",
        "sub": args.subject,
        "tenant_id": args.tenant,
        "hosts": hosts,
        "methods": methods,
        "ports": ports,
        "iat": now,
        "nbf": now - 5,
        "exp": now + args.ttl,
        "jti": str(uuid.uuid4())
    }
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode()) +
        "." +
        b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    ).encode("ascii")
    with tempfile.TemporaryDirectory(prefix="kalki-egress-sign-") as temp_dir:
        message_file = Path(temp_dir) / "signing-input"
        signature_file = Path(temp_dir) / "signature"
        message_file.write_bytes(signing_input)
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign", "-inkey", str(args.private_key),
                "-rawin", "-in", str(message_file), "-out", str(signature_file)
            ],
            check=True, capture_output=True
        )
        signature = signature_file.read_bytes()
    sys.stdout.write(signing_input.decode("ascii") + "." + b64url(signature) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
