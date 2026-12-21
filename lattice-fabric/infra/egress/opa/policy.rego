package envoy.authz

import rego.v1
import input.attributes.request.http as http

default allow := false

verified_claims := claims if {
  authorization := http.headers.authorization
  startswith(authorization, "Bearer ")
  jwt := substring(authorization, 7, -1)
  [verified, _, claims] := io.jwt.decode_verify(jwt, {
    "cert": json.marshal(data.jwt.jwks),
    "alg": "EdDSA",
    "iss": "kalki-execution",
    "aud": "kalki-egress"
  })
  verified == true
}

authority_parts := split(http.headers[":authority"], ":")

host := lower(trim_suffix(authority_parts[0], ".")) if {
  count(authority_parts) == 1 or count(authority_parts) == 2
}

port := to_number(authority_parts[1]) if {
  count(authority_parts) == 2
}

port := 443 if {
  count(authority_parts) == 1
  http.headers[":scheme"] == "https"
}

port := 80 if {
  count(authority_parts) == 1
  http.headers[":scheme"] == "http"
}

valid_host if {
  regex.match("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", host)
  regex.match("[a-z]", host)
  not contains(host, "..")
  not endswith(host, ".local")
  not endswith(host, ".internal")
  not endswith(host, ".localhost")
}

scheme_and_port_allowed if {
  http.method == "CONNECT"
  port == 443
}

scheme_and_port_allowed if {
  http.method != "CONNECT"
  http.headers[":scheme"] == "https"
  port == 443
}

scheme_and_port_allowed if {
  http.method != "CONNECT"
  http.headers[":scheme"] == "http"
  port == 80
}

allow if {
  verified_claims.tenant_id != ""
  verified_claims.sub != ""
  verified_claims.jti != ""
  http.headers["x-request-id"] != ""
  not http.headers["x-kalki-tenant"]
  not http.headers["x-kalki-destination"]
  not http.headers["x-kalki-policy-id"]
  valid_host
  host in verified_claims.hosts
  http.method in verified_claims.methods
  port in verified_claims.ports
  port == 80 or port == 443
  scheme_and_port_allowed
}

headers := {
  "x-kalki-tenant": verified_claims.tenant_id,
  "x-kalki-destination": host,
  "x-kalki-policy-id": "kalki-egress-v1"
} if allow

request_headers_to_remove := [
  "authorization",
  "x-kalki-tenant",
  "x-kalki-destination",
  "x-kalki-policy-id"
] if allow

result := {
  "allowed": true,
  "headers": headers,
  "request_headers_to_remove": request_headers_to_remove
} if allow

result := {
  "allowed": false,
  "http_status": 403,
  "body": "egress policy denied"
} if not allow
