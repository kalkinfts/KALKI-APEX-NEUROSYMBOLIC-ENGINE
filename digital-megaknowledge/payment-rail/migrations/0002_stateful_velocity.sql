-- Stateful PCSE velocity reservations v1.
-- This migration provides an atomic database primitive. It is not a bank connector.
-- All amounts are integer minor units; no floating-point arithmetic is used.

CREATE TABLE IF NOT EXISTS entity_velocity_policy (
    entity_id                 text PRIMARY KEY,
    rolling_cap_minor         numeric(39, 0) NOT NULL CHECK (rolling_cap_minor >= 0),
    multisig_threshold_minor  numeric(39, 0) NOT NULL CHECK (multisig_threshold_minor > 0),
    signers_below_threshold   integer NOT NULL CHECK (signers_below_threshold >= 1),
    signers_at_threshold      integer NOT NULL CHECK (signers_at_threshold >= 2),
    last_nonce                numeric(20, 0) NOT NULL DEFAULT 0
                              CHECK (last_nonce >= 0 AND last_nonce <= 18446744073709551615),
    policy_hash               bytea NOT NULL CHECK (octet_length(policy_hash) = 32),
    enabled                   boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS entity_velocity_reservation (
    entity_id          text NOT NULL REFERENCES entity_velocity_policy(entity_id),
    tx_id              text NOT NULL,
    nonce              numeric(20, 0) NOT NULL
                       CHECK (nonce > 0 AND nonce <= 18446744073709551615),
    amount_minor       numeric(39, 0) NOT NULL
                       CHECK (amount_minor > 0 AND amount_minor <= 340282366920938463463374607431768211455),
    reserved_at        timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    rolling_after      numeric(39, 0) NOT NULL,
    policy_hash        bytea NOT NULL CHECK (octet_length(policy_hash) = 32),
    active             boolean NOT NULL DEFAULT true,
    PRIMARY KEY (entity_id, tx_id),
    UNIQUE (entity_id, nonce),
    CHECK (expires_at > reserved_at)
);

CREATE INDEX IF NOT EXISTS entity_velocity_active_window_idx
    ON entity_velocity_reservation (entity_id, reserved_at)
    WHERE active = true;

-- Call inside the same transaction that inserts the corresponding outbox row.
-- The policy row lock serializes all reservations for one entity. The rolling
-- volume is recomputed from active reservations in the exact preceding 24h.
-- A false result means reject and roll back the caller's transaction.
CREATE OR REPLACE FUNCTION kalki_reserve_stateful_velocity(
    p_entity_id text,
    p_tx_id text,
    p_nonce numeric,
    p_amount_minor numeric,
    p_verified_signer_count integer
) RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    v_policy entity_velocity_policy%ROWTYPE;
    v_now timestamptz := clock_timestamp();
    v_rolling numeric(39, 0);
    v_projected numeric(39, 0);
    v_required integer;
BEGIN
    IF p_entity_id IS NULL OR length(p_entity_id) = 0
       OR p_tx_id IS NULL OR length(p_tx_id) = 0
       OR p_nonce IS NULL OR p_nonce <= 0 OR p_nonce > 18446744073709551615
       OR p_amount_minor IS NULL OR p_amount_minor <= 0
       OR p_amount_minor > 340282366920938463463374607431768211455
       OR p_verified_signer_count IS NULL OR p_verified_signer_count < 0 THEN
        RETURN false;
    END IF;

    SELECT * INTO v_policy
    FROM entity_velocity_policy
    WHERE entity_id = p_entity_id
    FOR UPDATE;

    IF NOT FOUND OR NOT v_policy.enabled THEN
        RETURN false;
    END IF;

    -- Replay/ordering protection is checked while holding the same entity lock.
    IF p_nonce <> v_policy.last_nonce + 1 THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1 FROM entity_velocity_reservation
        WHERE entity_id = p_entity_id AND tx_id = p_tx_id
    ) THEN
        RETURN false;
    END IF;

    SELECT COALESCE(SUM(amount_minor), 0)
    INTO v_rolling
    FROM entity_velocity_reservation
    WHERE entity_id = p_entity_id
      AND active = true
      AND reserved_at > v_now - INTERVAL '24 hours'
      AND reserved_at <= v_now;

    v_projected := v_rolling + p_amount_minor;
    v_required := CASE
        WHEN v_projected >= v_policy.multisig_threshold_minor
            THEN v_policy.signers_at_threshold
        ELSE v_policy.signers_below_threshold
    END;

    IF v_projected > v_policy.rolling_cap_minor
       OR p_verified_signer_count < v_required THEN
        RETURN false;
    END IF;

    INSERT INTO entity_velocity_reservation (
        entity_id, tx_id, nonce, amount_minor, reserved_at, expires_at,
        rolling_after, policy_hash, active
    ) VALUES (
        p_entity_id, p_tx_id, p_nonce, p_amount_minor, v_now,
        v_now + INTERVAL '24 hours', v_projected, v_policy.policy_hash, true
    );

    UPDATE entity_velocity_policy
    SET last_nonce = p_nonce
    WHERE entity_id = p_entity_id;

    RETURN true;
END;
$$;

-- Deactivate only after an independently authenticated cancellation/reversal
-- decision. This function does not erase history and is not a payment reversal.
CREATE OR REPLACE FUNCTION kalki_release_velocity_reservation(
    p_entity_id text,
    p_tx_id text
) RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    v_rows integer;
BEGIN
    UPDATE entity_velocity_reservation
    SET active = false
    WHERE entity_id = p_entity_id AND tx_id = p_tx_id AND active = true;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows = 1;
END;
$$;

-- Do not expose policy reservation or release primitives to arbitrary DB roles.
-- Deployment must explicitly GRANT EXECUTE to the narrowly scoped intake service role.
REVOKE ALL ON FUNCTION kalki_reserve_stateful_velocity(text, text, numeric, numeric, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION kalki_release_velocity_reservation(text, text) FROM PUBLIC;
