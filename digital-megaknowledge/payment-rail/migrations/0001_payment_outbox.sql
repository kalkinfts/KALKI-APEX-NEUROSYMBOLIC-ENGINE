-- KALKI payment-intake outbox v1.
-- Intake only: no bank dispatch, custody, or settlement is performed by this schema.
CREATE TABLE IF NOT EXISTS payment_outbox (
    tx_id                  text PRIMARY KEY CHECK (length(tx_id) BETWEEN 1 AND 128),
    sender_domain          text NOT NULL CHECK (length(sender_domain) BETWEEN 1 AND 253),
    sender_nonce           bigint NOT NULL CHECK (sender_nonce > 0),
    idempotency_key        bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_key) = 32),
    canonical_ir           jsonb NOT NULL CHECK (octet_length(canonical_ir::text) <= 65536),
    canonical_ir_hash      bytea NOT NULL CHECK (octet_length(canonical_ir_hash) = 32),
    policy_hash            bytea NOT NULL CHECK (octet_length(policy_hash) = 32),
    proof_artifact_hash    bytea CHECK (proof_artifact_hash IS NULL OR octet_length(proof_artifact_hash) = 32),
    signature_key_id       text,
    amount_minor           numeric(39, 0) NOT NULL CHECK (amount_minor > 0 AND amount_minor <= 340282366920938463463374607431768211455),
    tax_withheld_minor     numeric(39, 0) NOT NULL CHECK (tax_withheld_minor >= 0 AND tax_withheld_minor < amount_minor AND tax_withheld_minor <= 340282366920938463463374607431768211455),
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

CREATE OR REPLACE FUNCTION kalki_enforce_outbox_transition()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = OLD.state THEN
        NEW.updated_at := now();
        RETURN NEW;
    END IF;
    IF NOT (
        (OLD.state = 'RECEIVED' AND NEW.state IN ('VERIFIED','REJECTED','QUARANTINED')) OR
        (OLD.state = 'VERIFIED' AND NEW.state IN ('CANARY_SHADOW','READY_FOR_DISPATCH','REJECTED','QUARANTINED')) OR
        (OLD.state = 'CANARY_SHADOW' AND NEW.state IN ('READY_FOR_DISPATCH','REJECTED','QUARANTINED')) OR
        (OLD.state = 'READY_FOR_DISPATCH' AND NEW.state IN ('DISPATCHING','REJECTED','QUARANTINED')) OR
        (OLD.state = 'DISPATCHING' AND NEW.state IN ('DISPATCHED','UNKNOWN_NEEDS_RECONCILIATION','REJECTED')) OR
        (OLD.state = 'DISPATCHED' AND NEW.state IN ('SETTLED','UNKNOWN_NEEDS_RECONCILIATION')) OR
        (OLD.state = 'UNKNOWN_NEEDS_RECONCILIATION' AND NEW.state IN ('SETTLED','REJECTED','QUARANTINED'))
    ) THEN
        RAISE EXCEPTION 'illegal payment_outbox transition: % -> %', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS payment_outbox_transition_guard ON payment_outbox;
CREATE TRIGGER payment_outbox_transition_guard
BEFORE UPDATE OF state ON payment_outbox
FOR EACH ROW EXECUTE FUNCTION kalki_enforce_outbox_transition();

-- Reserve velocity in the caller's transaction. A false result means the
-- policy limit would be exceeded; caller must roll back the surrounding tx.
CREATE OR REPLACE FUNCTION kalki_reserve_velocity(
    p_scope text,
    p_window_start timestamptz,
    p_window_end timestamptz,
    p_amount numeric,
    p_limit numeric
) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    v_used numeric;
BEGIN
    IF p_amount <= 0 OR p_limit < 0 OR p_window_end <= p_window_start THEN
        RETURN false;
    END IF;
    INSERT INTO payment_velocity_bucket (
        account_scope, window_start, window_end, amount_minor_used, policy_limit_minor
    ) VALUES (p_scope, p_window_start, p_window_end, 0, p_limit)
    ON CONFLICT (account_scope, window_start) DO NOTHING;

    SELECT amount_minor_used INTO v_used
    FROM payment_velocity_bucket
    WHERE account_scope = p_scope AND window_start = p_window_start
    FOR UPDATE;

    IF v_used + p_amount > p_limit THEN
        RETURN false;
    END IF;

    UPDATE payment_velocity_bucket
    SET amount_minor_used = amount_minor_used + p_amount,
        policy_limit_minor = p_limit
    WHERE account_scope = p_scope AND window_start = p_window_start;
    RETURN true;
END;
$$;
