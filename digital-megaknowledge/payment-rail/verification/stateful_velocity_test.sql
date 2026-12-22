\set ON_ERROR_STOP on
BEGIN;

INSERT INTO entity_velocity_policy (
    entity_id, rolling_cap_minor, multisig_threshold_minor,
    signers_below_threshold, signers_at_threshold, last_nonce,
    policy_hash, enabled
) VALUES (
    'pcse-ci-entity', 5000000, 1000000, 1, 2, 0,
    decode(repeat('ab', 32), 'hex'), true
);

-- Reproduce smurfing: the transaction that takes cumulative spend across
-- threshold must require two signers, even though each individual amount is small.
DO $$
BEGIN
    IF NOT kalki_reserve_stateful_velocity('pcse-ci-entity', 'small-1', 1, 999900, 1, clock_timestamp()) THEN
        RAISE EXCEPTION 'first below-threshold reservation should pass';
    END IF;
    IF kalki_reserve_stateful_velocity('pcse-ci-entity', 'small-2', 2, 100, 1, clock_timestamp()) THEN
        RAISE EXCEPTION 'threshold-crossing reservation must require two signers';
    END IF;
    IF NOT kalki_reserve_stateful_velocity('pcse-ci-entity', 'small-2-approved', 2, 100, 2, clock_timestamp()) THEN
        RAISE EXCEPTION 'threshold-crossing reservation with two signers should pass';
    END IF;
END $$;

-- Replay and nonce gaps fail closed.
DO $$
BEGIN
    IF kalki_reserve_stateful_velocity('pcse-ci-entity', 'small-2-approved', 3, 1, 2, clock_timestamp()) THEN
        RAISE EXCEPTION 'duplicate transaction must be rejected';
    END IF;
    IF kalki_reserve_stateful_velocity('pcse-ci-entity', 'nonce-gap', 4, 1, 2, clock_timestamp()) THEN
        RAISE EXCEPTION 'nonce gap must be rejected';
    END IF;
END $$;

-- A reservation expires from the exact rolling window without resetting a
-- fixed midnight/day bucket. Test uses a separate entity and explicit old row.
INSERT INTO entity_velocity_policy (
    entity_id, rolling_cap_minor, multisig_threshold_minor,
    signers_below_threshold, signers_at_threshold, last_nonce,
    policy_hash, enabled
) VALUES (
    'pcse-ci-expiry', 5000000, 1000000, 1, 2, 1,
    decode(repeat('cd', 32), 'hex'), true
);
INSERT INTO entity_velocity_reservation (
    entity_id, tx_id, nonce, amount_minor, reserved_at, expires_at,
    rolling_after, policy_hash, active
) VALUES (
    'pcse-ci-expiry', 'expired-row', 1, 4000000,
    clock_timestamp() - INTERVAL '25 hours',
    clock_timestamp() - INTERVAL '1 hour',
    4000000, decode(repeat('cd', 32), 'hex'), true
);
DO $$
BEGIN
    IF NOT kalki_reserve_stateful_velocity('pcse-ci-expiry', 'fresh-window', 2, 100, 1, clock_timestamp()) THEN
        RAISE EXCEPTION 'reservation older than 24h must not count';
    END IF;
END $$;

ROLLBACK;
