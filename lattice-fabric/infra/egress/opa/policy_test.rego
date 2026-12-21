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
        "authorization": "Bearer eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDEiLCJtZXRob2RzIjpbIkdFVCIsIkNPTk5FQ1QiXSwibmJmIjowLCJwb3J0cyI6WzgwLDQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.ILfOGO2wfvBbJTIJHCF80UUOxC-aI0741dlY3Yo3GzBk6hUsjPLYiZiqsvzb05Zv66d8zXxYPBtry0CXq_WkCA",
        "x-request-id": "ci-request-0001"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"gqNF79GVHASw3P0r9ipz4DEpofocHQ5kzgN0w2Q5wzM","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}]}
  result.allowed == true
  result.headers["x-kalki-tenant"] == "tenant-test"
  result.headers["x-kalki-destination"] == "example.org"
  "authorization" in result.request_headers_to_remove
}

test_allow_scoped_connect_tunnel if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "CONNECT",
      "path": "",
      "headers": {
        ":authority": "example.org:443",
        ":scheme": "http",
        "authorization": "Bearer eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDEiLCJtZXRob2RzIjpbIkdFVCIsIkNPTk5FQ1QiXSwibmJmIjowLCJwb3J0cyI6WzgwLDQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.ILfOGO2wfvBbJTIJHCF80UUOxC-aI0741dlY3Yo3GzBk6hUsjPLYiZiqsvzb05Zv66d8zXxYPBtry0CXq_WkCA",
        "x-request-id": "ci-request-0002"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"gqNF79GVHASw3P0r9ipz4DEpofocHQ5kzgN0w2Q5wzM","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}]}
  result.allowed == true
}

test_deny_unlisted_host if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "evil.example.org",
        ":scheme": "https",
        "authorization": "Bearer eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDEiLCJtZXRob2RzIjpbIkdFVCIsIkNPTk5FQ1QiXSwibmJmIjowLCJwb3J0cyI6WzgwLDQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.ILfOGO2wfvBbJTIJHCF80UUOxC-aI0741dlY3Yo3GzBk6hUsjPLYiZiqsvzb05Zv66d8zXxYPBtry0CXq_WkCA",
        "x-request-id": "ci-request-0003"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"gqNF79GVHASw3P0r9ipz4DEpofocHQ5kzgN0w2Q5wzM","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}]}
  result.allowed == false
}

test_deny_private_ip_literal if {
  result := data.envoy.authz.result with input as {
    "attributes": {"request": {"http": {
      "method": "GET",
      "path": "/",
      "headers": {
        ":authority": "127.0.0.1",
        ":scheme": "http",
        "authorization": "Bearer eyJhbGciOiJFZERTQSIsImtpZCI6ImthbGtpLWNpLXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiJrYWxraS1lZ3Jlc3MiLCJleHAiOjQxMDI0NDQ4MDAsImhvc3RzIjpbImV4YW1wbGUub3JnIl0sImlzcyI6ImthbGtpLWV4ZWN1dGlvbiIsImp0aSI6ImNpLXRlc3QtanRpLTAwMDEiLCJtZXRob2RzIjpbIkdFVCIsIkNPTk5FQ1QiXSwibmJmIjowLCJwb3J0cyI6WzgwLDQ0M10sInN1YiI6ImNpLXRlc3Qtd29ya2VyIiwidGVuYW50X2lkIjoidGVuYW50LXRlc3QifQ.ILfOGO2wfvBbJTIJHCF80UUOxC-aI0741dlY3Yo3GzBk6hUsjPLYiZiqsvzb05Zv66d8zXxYPBtry0CXq_WkCA",
        "x-request-id": "ci-request-0004"
      }
    }}}
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"gqNF79GVHASw3P0r9ipz4DEpofocHQ5kzgN0w2Q5wzM","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}]}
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
  } with data.jwt.jwks as {"keys":[{"kty":"OKP","crv":"Ed25519","x":"gqNF79GVHASw3P0r9ipz4DEpofocHQ5kzgN0w2Q5wzM","use":"sig","alg":"EdDSA","kid":"kalki-ci-test"}]}]}
  result.allowed == false
}
