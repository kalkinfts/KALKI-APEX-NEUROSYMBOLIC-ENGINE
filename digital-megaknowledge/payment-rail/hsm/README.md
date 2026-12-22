# PKCS#11 Ed25519 signing bridge contract

## Boundary

The HSM signer is a separate privileged service. Postfix and the payment-intake
worker do not receive HSM PINs, private-key bytes, token sessions, or signing-key
handles. They submit a bounded signing request only after independently verifying
the exact canonical IR, policy digest, Lean artifact digest, expiry and replay state.

## Signed message format

The signer must construct these exact bytes (network byte order):

1. ASCII domain separator: KALKI-PAYMENT-ARTIFACT\0v1
2. 32-byte BLAKE3 digest of the versioned canonical IR
3. 32-byte policy artifact digest
4. 32-byte independently replayable Lean proof artifact digest
5. 8-byte big-endian expiry timestamp in milliseconds
6. 8-byte big-endian sender nonce
7. 2-byte big-endian key-id length, followed by UTF-8 key-id bytes

The artifact envelope records the message format version, digest algorithm, signature
algorithm, key ID, canonical IR digest, policy digest, proof digest, expiry, nonce and
signature bytes. The verifier must reconstruct the signed bytes; it must not trust
fields copied from the untrusted request.

## Token requirements

- Ed25519 private key generated and retained as non-extractable inside an approved HSM.
- PKCS#11 object attributes: CKA_SIGN=true, CKA_PRIVATE=true, CKA_SENSITIVE=true,
  CKA_EXTRACTABLE=false; public key is exportable for offline verification.
- Use CKM_EDDSA only when the selected HSM and PKCS#11 module explicitly support the
  required Ed25519 mechanism and its parameter semantics. Do not silently fall back
  to software signing or a different curve.
- PIN and activation credentials delivered through an OS credential facility (for
  example systemd credentials), never command-line arguments, source files or logs.
- Restrict the signer socket to the dedicated service identity. Apply request size,
  rate, concurrency and timeout limits. Log key ID and digest, never PIN or private data.
- Maintain a signed key-rotation and revocation manifest. Verify old signatures using
  the key version that was active at signing time.

## Failure behavior

Missing token, unsupported mechanism, revoked key, invalid signature, stale policy,
expired envelope, timeout or HSM error means no artifact admission. The outbox remains
unsettled and enters a retryable or reconciliation state according to whether a
signature was created. Never dispatch a bank instruction on a signing timeout.

## Not yet implemented

This contract is not a working PKCS#11 client. No HSM, token, key, credential or
production signing endpoint is configured in this repository. Implementation requires
the actual HSM model/module, PKCS#11 library version, supported EdDSA mechanism and
independent integration tests with a non-production token.
