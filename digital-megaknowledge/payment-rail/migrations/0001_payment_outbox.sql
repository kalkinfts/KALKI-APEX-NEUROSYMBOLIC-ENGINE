-- KALKI payment-intake outbox v1.
-- Intake only: no bank dispatch, custody, or settlement is performed by this schema.
CREATE TABLE IF NOT EXISTS payment_outbox (
    tx_id                  text PRIMARY KEY CHECK (length(tx_id) BETWEEN 1 AND 128),
    sender_domain          text NOT NULL CHECK (length(sender_domain) BETWEEN 1 AND 253),
    sender_nonce           bigint NOT NULL CHECK (sender_nonce > 0),
    idempotency_key        bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_key) = 32),
    canonical_ir           jsonb NOT NULL,
    canonical_ir_hash      bytea NOT NULL CHECK (octet_length(canonical_ir_hash) = 32),
    policy_hash            bytea NOT NULL CHECK (octet_length(policy_hash) = 32),
    proof_artifact_hash    bytea CHECK (proof_artifact_hash IS NULL OR octet_length(proof_artifact_hash) = 32),
    signature_key_id       text,
    amount_minor           numeric(39, 0) NOT NULL CHECK (amount_minor > 0),
    tax_withheld_minor     numeric(39, 0) NOT NULL CHECK (tax_withheld_minor >= 0 AND tax_withheld_minor < amount_minor),
    destination_ref        text NOT NULL CHECK (length(destination_ref) BETWEEN 1 AND 128),
    state                  text NOT NULL DEFAULT 'RECEIVED'
                           CHECK (state IN ('RECEIVED','VERIFIED','CANARY_SHADOW',
                             'READY_FOR_DISPATCH','DISPATCHING','DISPATCHED','SETTLED',
                             'REJECTED','QUARANTINED','UNKNOWN_NEEDS_RECONCILIATION')),
    attempt_count          integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    lease_owner            text,
    lease_until            timestamptz,
    provider_reference     text,
    last_error_code        text,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    settled_at             timestamptz,
    UNIQUE (sender_domain, sender_nonce)
);

CREATE INDEX IF NOT EXISTS payment_outbox_ready_idx
    ON payment_outbox (created_at, tx_id)
    WHERE state IN ('READY_FOR_DISPATCH', 'DISPATCHING', 'UNKNOWN_NEEDS_RECONCILIATION');

CREATE TABLE IF NOT EXISTS payment_velocity_bucket (
    account_scope          text NOT NULL,
    window_start           timestamptz NOT NULL,
    window_end             timestamptz NOT NULL,
    amount_minor_used      numeric(39, 0) NOT NULL DEFAULT 0 CHECK (amount_minor_used >= 0),
    policy_limit_minor     numeric(39, 0) NOT NULL CHECK (policy_limit_minor >= 0),
    PRIMARY KEY (account_scope, window_start),
    CHECK (window_end > window_start)
);

-- Claim work with SELECT ... FOR UPDATE SKIP LOCKED inside a short transaction.
-- A worker MUST persist DISPATCHING and its stable provider idempotency key before
-- network I/O. A timeout transitions to UNKNOWN_NEEDS_RECONCILIATION; never blindly
-- re-dispatch until provider status is queried using the same idempotency key.
