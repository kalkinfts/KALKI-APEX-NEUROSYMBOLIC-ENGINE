#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/secrets}"
DATA_FILE="${2:-${SCRIPT_DIR}/opa/data.json}"
PRIVATE_KEY="${OUT_DIR}/egress-signing-private.pem"
PUBLIC_KEY="${OUT_DIR}/egress-signing-public.pem"

if [[ -e "${PRIVATE_KEY}" || -e "${PUBLIC_KEY}" ]]; then
  echo "Refusing to overwrite an existing signing key. Rotate keys explicitly." >&2
  exit 1
fi

umask 077
mkdir -p "${OUT_DIR}"
openssl genpkey -algorithm ED25519 -out "${PRIVATE_KEY}"
openssl pkey -in "${PRIVATE_KEY}" -pubout -out "${PUBLIC_KEY}"
chmod 600 "${PRIVATE_KEY}"
chmod 644 "${PUBLIC_KEY}"

# Verify the generated Ed25519 pair before publishing its public JWK.
CHECK_DIR="$(mktemp -d)"
trap 'rm -rf "${CHECK_DIR}"' EXIT
printf 'kalki-ed25519-key-check' > "${CHECK_DIR}/message"
openssl pkeyutl -sign -inkey "${PRIVATE_KEY}" -rawin -in "${CHECK_DIR}/message" -out "${CHECK_DIR}/signature"
openssl pkeyutl -verify -pubin -inkey "${PUBLIC_KEY}" -rawin -in "${CHECK_DIR}/message" -sigfile "${CHECK_DIR}/signature"

python3 - "${PUBLIC_KEY}" "${DATA_FILE}" "${KALKI_JWT_KID:-kalki-egress-01}" <<'PY'
import base64
import json
import subprocess
import sys
from pathlib import Path

public_key = Path(sys.argv[1])
data_file = Path(sys.argv[2])
kid = sys.argv[3]
der = subprocess.run(
    ["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"],
    check=True, capture_output=True
).stdout
raw_public = der[-32:]
x = base64.urlsafe_b64encode(raw_public).rstrip(b"=").decode("ascii")
document = {
    "jwt": {
        "jwks": {
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid
            }]
        }
    }
}
data_file.parent.mkdir(parents=True, exist_ok=True)
data_file.write_text(json.dumps(document, indent=2) + "\n")
data_file.chmod(0o644)
print(f"Public JWKS written to {data_file}. Keep the private key outside source control.")
PY
