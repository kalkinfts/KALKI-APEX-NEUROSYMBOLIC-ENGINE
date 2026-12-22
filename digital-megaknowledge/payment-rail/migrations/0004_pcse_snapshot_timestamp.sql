-- Bind the database timestamp used by the kernel snapshot to the reservation.
-- The adapter obtains this timestamp only after acquiring the entity policy row lock.
DROP FUNCTION IF EXISTS kalki_reserve_stateful_velocity(text, text, numeric, numeric, integer);

CREATE FUNCTION kalki_reserve_stateful_velocity(
    p_entity_id text,
    p_tx_id text,
    p_nonce numeric,
    p_amount_minor numeric,
    p_verified_signer_count integer,
    p_admission_time timestamptz
) RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    v_policy entity_velocity_policy%ROWTYPE;
    v_now timestamptz := p_admission_time;
    v_rolling numeric(39, 0);
    v_projected numeric(39, 0);
    v_required integer;
BEGIN
    IF p_admission_time IS NULL
       OR p_admission_time < clock_timestamp() - INTERVAL '5 seconds'
       OR p_admission_time > clock_timestamp() + INTERVAL '1 second'
       OR p_entity_id IS NULL OR length(p_entity_id) = 0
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

REVOKE ALL ON FUNCTION kalki_reserve_stateful_velocity(text, text, numeric, numeric, integer, timestamptz) FROM PUBLIC;
