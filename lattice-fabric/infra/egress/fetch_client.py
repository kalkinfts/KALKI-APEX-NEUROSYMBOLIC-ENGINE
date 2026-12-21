#!/usr/bin/env python3
"""Per-request HTTPS fetch client for the KALKI Envoy forward-proxy gate."""
from __future__ import annotations

import argparse
import base64
import json
import http.client
import ipaddress
import os
import re
import socket
import sys
import uuid
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_|~-]+$")
BLOCKED_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection",
    "proxy-connection", "proxy-authorization", "upgrade", "te", "trailer", "idempotency-key",
    "keep-alive", "accept-encoding", "expect", "forwarded", "x-request-id", "x-forwarded-host",
    "x-forwarded-proto", "x-forwarded-for", "x-real-ip", "x-kalki-egress-token", "x-kalki-tenant",
    "x-kalki-destination", "x-kalki-policy-id"
}


def _parse_target(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("only absolute HTTPS URLs are permitted")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("URL userinfo and fragments are not permitted")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("invalid destination port") from exc
    if port != 443:
        raise ValueError("only destination port 443 is permitted")

    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    labels = host.split(".")
    if len(labels) < 2 or any(
        len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("destination must be a valid exact DNS hostname")
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError("internal hostnames are not permitted")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not permitted")

    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="!$&'()*+,-./:;=?@_~%")
    target = urlunsplit(("https", host, path, query, ""))
    return host, target


def _token_subject(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("malformed KALKI egress token")
    try:
        payload = base64.urlsafe_b64decode(parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4))
        claims = json.loads(payload)
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("malformed KALKI egress token claims") from exc
    subject = claims.get("sub") if isinstance(claims, dict) else None
    if (
        not isinstance(subject, str)
        or not 16 <= len(subject) <= 200
        or not re.fullmatch(r"[A-Za-z0-9._:-]{16,200}", subject)
    ):
        raise ValueError("KALKI token subject is not a safe idempotency key")
    return subject


def build_request(
    url: str,
    method: str,
    headers: dict[str, str],
    body: bytes,
    token: str,
    max_request_bytes: int = 1_048_576,
) -> bytes:
    host, target = _parse_target(url)
    method = method.upper()
    if method not in ALLOWED_METHODS:
        raise ValueError("unsupported HTTP method")
    if not token or len(token) > 8192 or "\r" in token or "\n" in token:
        raise ValueError("a valid KALKI egress token is required")
    if len(body) > max_request_bytes:
        raise ValueError("request body exceeds the 1 MiB limit")

    safe_headers: dict[str, str] = {}
    seen_header_names: set[str] = set()
    for name, value in headers.items():
        lower = name.lower()
        if lower in seen_header_names:
            raise ValueError(f"duplicate case-insensitive header: {name}")
        seen_header_names.add(lower)
        if (
            not HEADER_NAME.fullmatch(name)
            or lower in BLOCKED_HEADERS
            or lower.startswith(("x-envoy-", "x-forwarded-", "x-kalki-", "proxy-"))
        ):
            raise ValueError(f"caller may not set header: {name}")
        if "\r" in value or "\n" in value:
            raise ValueError(f"invalid newline in header: {name}")
        safe_headers[name] = value

    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        safe_headers["Idempotency-Key"] = _token_subject(token)

    lines = [
        f"{method} {target} HTTP/1.1",
        f"Host: {host}",
        "Connection: close",
        "Accept-Encoding: identity",
        "User-Agent: KALKI-EgressClient/1.0",
        f"X-Kalki-Egress-Token: {token}",
        f"X-Request-Id: {uuid.uuid4()}",
    ]
    if body or method in {"POST", "PUT", "PATCH"}:
        lines.append(f"Content-Length: {len(body)}")
    for name, value in safe_headers.items():
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | str = b"",
    token: str | None = None,
    proxy: str | None = None,
    timeout: float = 20.0,
    max_response_bytes: int = 1_048_576,
) -> tuple[int, str, list[tuple[str, str]], bytes]:
    token = token or os.environ.get("KALKI_EGRESS_TOKEN", "")
    proxy = proxy or os.environ.get("KALKI_EGRESS_PROXY", "http://10.203.0.1:15001")
    proxy_parts = urlsplit(proxy)
    if (
        proxy_parts.scheme != "http"
        or proxy_parts.hostname != "10.203.0.1"
        or proxy_parts.port != 15001
        or proxy_parts.username
        or proxy_parts.password
        or proxy_parts.path not in ("", "/")
        or proxy_parts.query
        or proxy_parts.fragment
    ):
        raise ValueError("KALKI_EGRESS_PROXY must be http://10.203.0.1:15001")
    if not 1 <= max_response_bytes <= 1_048_576:
        raise ValueError("response limit must be between 1 byte and 1 MiB")
    if not 0 < timeout <= 30:
        raise ValueError("timeout must be greater than zero and at most 30 seconds")
    if body is None:
        body_bytes = b""
    elif isinstance(body, str):
        body_bytes = body.encode("utf-8")
    else:
        body_bytes = body
    if len(body_bytes) > 1_048_576:
        raise ValueError("request body exceeds 1 MiB")
    wire = build_request(url, method, headers or {}, body_bytes, token)

    with socket.create_connection((proxy_parts.hostname, proxy_parts.port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(wire)
        response = http.client.HTTPResponse(sock)
        response.begin()
        response_body = response.read(max_response_bytes + 1)
        if len(response_body) > max_response_bytes:
            raise ValueError("response body exceeds configured maximum")
        result = (response.status, response.reason, response.getheaders(), response_body)
        response.close()
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--header", action="append", default=[], help="Header in NAME: VALUE form; avoid putting secrets on the command line.")
    parser.add_argument("--body-file", type=Path)
    parser.add_argument("--max-response-bytes", type=int, default=1_048_576)
    args = parser.parse_args()

    if not 1 <= args.max_response_bytes <= 1_048_576:
        parser.error("--max-response-bytes must be between 1 byte and 1 MiB")
    headers: dict[str, str] = {}
    for item in args.header:
        name, separator, value = item.partition(":")
        if not separator:
            parser.error("--header must use NAME: VALUE")
        headers[name.strip()] = value.lstrip()

    if args.body_file and args.body_file.stat().st_size > 1_048_576:
        parser.error("request body exceeds 1 MiB")
    body = args.body_file.read_bytes() if args.body_file else b""
    status, reason, response_headers, response_body = request(
        args.url, args.method, headers, body,
        max_response_bytes=args.max_response_bytes
    )
    print(f"HTTP {status} {reason}", file=sys.stderr)
    for name, value in response_headers:
        print(f"{name}: {value}", file=sys.stderr)
    sys.stdout.buffer.write(response_body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
