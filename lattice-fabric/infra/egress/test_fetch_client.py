import base64
import json
import unittest

TOKEN = "header." + base64.urlsafe_b64encode(json.dumps({"sub": "idem-key-0123456789"}).encode()).decode().rstrip("=") + ".signature"

from fetch_client import build_request, _parse_target


class FetchClientTests(unittest.TestCase):
    def test_absolute_form_https_request_and_scoped_token(self):
        wire = build_request(
            "https://example.org/v1/items?q=1",
            "GET",
            {"Authorization": "Bearer upstream-secret"},
            b"",
            TOKEN
        )
        head = wire.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        self.assertTrue(head.startswith("GET https://example.org/v1/items?q=1 HTTP/1.1"))
        self.assertIn("X-Kalki-Egress-Token: signed-kalki-token", head)
        self.assertIn("Authorization: Bearer upstream-secret", head)
        self.assertNotIn("CONNECT ", head)

    def test_reject_http_and_nonstandard_port(self):
        with self.assertRaises(ValueError):
            _parse_target("http://example.org/")
        with self.assertRaises(ValueError):
            _parse_target("https://example.org:8443/")

    def test_reject_ip_literal_and_internal_names(self):
        with self.assertRaises(ValueError):
            _parse_target("https://127.0.0.1/")
        with self.assertRaises(ValueError):
            _parse_target("https://service.internal/")

    def test_mutating_request_uses_signed_execution_idempotency_key(self):
        wire = build_request(
            "https://api.example.org/v1/items",
            "POST",
            {"Content-Type": "application/json"},
            b'{"ok":true}',
            TOKEN,
        )
        head = wire.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        self.assertIn("Idempotency-Key: idem-key-0123456789", head)

    def test_caller_idempotency_key_is_preserved(self):
        wire = build_request(
            "https://api.example.org/v1/items",
            "POST",
            {"Idempotency-Key": "caller-key-0123456789"},
            b"{}",
            TOKEN,
        )
        head = wire.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        self.assertIn("Idempotency-Key: caller-key-0123456789", head)
        self.assertNotIn("Idempotency-Key: idem-key-0123456789", head)

    def test_reject_spoofed_policy_headers(self):
        with self.assertRaises(ValueError):
            build_request(
                "https://example.org/",
                "GET",
                {"X-Kalki-Tenant": "attacker"},
                b"",
                "signed-kalki-token"
            )

    def test_reject_header_injection(self):
        with self.assertRaises(ValueError):
            build_request(
                "https://example.org/",
                "GET",
                {"X-Test": "ok\r\nX-Evil: yes"},
                b"",
                "signed-kalki-token"
            )


if __name__ == "__main__":
    unittest.main()
