package envoy.authz_test

import rego.v1

test_allow_scoped_https_request if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/robots.txt",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0001"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == true
  result.headers["x-kalki-tenant"] == "tenant-test"
  result.headers["x-kalki-destination"] == "example.org"
  "x-kalki-egress-token" in result.request_headers_to_remove
}

test_deny_unlisted_host if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "evil.example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0002"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}

test_deny_private_ip_literal if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "127.0.0.1",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0003"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}

test_deny_connect_tunnel if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "CONNECT",
      "path": "",
      "headers": {
        ":authority": "example.org:443",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0004"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}

test_deny_missing_token if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-request-id": "ci-request-0005"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}


test_deny_spoofed_tenant_header if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-kalki-tenant": "attacker-tenant",
        "x-request-id": "ci-request-0006"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}

test_deny_spoofed_envoy_header if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-envoy-original-dst-host": "127.0.0.1",
        "x-request-id": "ci-request-0007"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}


test_allow_scoped_post_with_matching_idempotency_key if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "POST",
      "path": "/v1/items",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0008",
        "idempotency-key": "ci-test-worker"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == true
}

test_deny_mutating_request_with_wrong_idempotency_key if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "POST",
      "path": "/v1/items",
      "headers": {
        ":authority": "example.org",
        ":scheme": "https",
        "x-kalki-egress-token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDIiLCJtZXRob2RzIjpbIkdFVCIsIlBPU1QiXSwibmJmIjowLCJwb3J0cyI6WzQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.IBi3UHi1j4lScmEnO6OKRACEkDpl1jj5iOoi06acqniCRUmUvFUYbohPDp48bzdCNGpv3wyXUvMMXI8_28K9DA",
        "x-request-id": "ci-request-0009",
        "idempotency-key": "attacker-selected-key"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"B45Kr5dH6GW5-CNB7g1nGvBbDq6zHZuc-zUCQkBCyMg","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}
  result.allowed == false
}
