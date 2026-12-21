-- KALKI Execution Fabric v1 admission, outbox and weighted settlement ledger.
-- Each active request reserves ceil(1.2 * resource_units). Settlement consumes
-- actual resource_units and releases the unused reservation margin.

BEGIN;

CREATE TABLE IF NOT EXISTS tenant_capacity_shards (
    tenant_id UUID NOT NULL,
    shard_no SMALLINT NOT NULL CHECK (shard_no BETWEEN 0 AND 63),
    capacity_units BIGINT NOT NULL CHECK (capacity_units >= 0),
    reserved_units BIGINT NOT NULL DEFAULT 0 CHECK (reserved_units >= 0),
    settled_units BIGINT NOT NULL DEFAULT 0 CHECK (settled_units >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, shard_no),
    CHECK (reserved_units + settled_units <= capacity_units)
);

CREATE TABLE IF NOT EXISTS webhook_settlement (
    tenant_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 200),
    event_id UUID NOT NULL,
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    payload JSONB NOT NULL,
    resource_units BIGINT NOT NULL CHECK (resource_units > 0),
    shard_no SMALLINT NOT NULL CHECK (shard_no BETWEEN 0 AND 63),
    status TEXT NOT NULL DEFAULT 'ADMITTED'
        CHECK (status IN ('ADMITTED', 'PUBLISHED', 'EXECUTING', 'EXECUTED', 'ACKED', 'FAILED')),
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    failure_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, idempotency_key),
    UNIQUE (tenant_id, event_id)
) PARTITION BY HASH (tenant_id);

ALTER TABLE webhook_settlement ADD COLUMN IF NOT EXISTS lease_owner TEXT;
ALTER TABLE webhook_settlement ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ;
ALTER TABLE webhook_settlement DROP CONSTRAINT IF EXISTS webhook_settlement_status_check;
ALTER TABLE webhook_settlement ADD CONSTRAINT webhook_settlement_status_check
    CHECK (status IN ('ADMITTED', 'PUBLISHED', 'EXECUTING', 'EXECUTED', 'ACKED', 'FAILED'));

DO $$
DECLARE part INTEGER;
BEGIN
    FOR part IN 0..15 LOOP
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS webhook_settlement_p%s PARTITION OF webhook_settlement FOR VALUES WITH (MODULUS 16, REMAINDER %s)',
            part, part
        );
    END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS capacity_reservations (
    tenant_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    shard_no SMALLINT NOT NULL,
    resource_units BIGINT NOT NULL CHECK (resource_units > 0),
    reserved_units BIGINT NOT NULL CHECK (reserved_units >= resource_units),
    released_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS webhook_outbox (
    tenant_id UUID NOT NULL,
    event_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    subject TEXT NOT NULL CHECK (subject LIKE 'egress.%' OR subject LIKE 'webhooks.%'),
    envelope BYTEA NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id)
);

DO $$
DECLARE envelope_type TEXT;
BEGIN
    SELECT data_type INTO envelope_type
      FROM information_schema.columns
     WHERE table_schema = current_schema()
       AND table_name = 'webhook_outbox'
       AND column_name = 'envelope';
    IF envelope_type = 'jsonb' THEN
        IF EXISTS (SELECT 1 FROM webhook_outbox) THEN
            RAISE EXCEPTION 'legacy JSONB outbox rows must be drained and reconciled before byte-exact envelope migration';
        END IF;
        ALTER TABLE webhook_outbox
            ALTER COLUMN envelope TYPE BYTEA
            USING convert_to(envelope::text, 'UTF8');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS webhook_outbox_pending_idx
    ON webhook_outbox (next_attempt_at, created_at)
    WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS settlement_results (
    tenant_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    result_hash BYTEA NOT NULL CHECK (octet_length(result_hash) = 32),
    result JSONB NOT NULL,
    committed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, idempotency_key)
);

DROP FUNCTION IF EXISTS admit_and_stage(UUID, TEXT, UUID, BYTEA, JSONB, BIGINT, SMALLINT, TEXT, JSONB);

CREATE OR REPLACE FUNCTION admit_and_stage(
    p_tenant UUID, p_key TEXT, p_event UUID, p_hash BYTEA,
    p_payload JSONB, p_units BIGINT, p_shard SMALLINT,
    p_subject TEXT, p_envelope BYTEA
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE
    existing_hash BYTEA;
    existing_event UUID;
    v_reserved_units BIGINT;
    v_envelope JSONB;
BEGIN
    IF p_units <= 0 OR p_units > 1000000 OR octet_length(p_hash) <> 32
       OR length(p_key) < 16 OR length(p_key) > 200
       OR p_shard NOT BETWEEN 0 AND 63
       OR p_subject IS DISTINCT FROM ('webhooks.inbound.' || p_tenant::text)
       OR p_payload IS NULL OR jsonb_typeof(p_payload) IS DISTINCT FROM 'object'
       OR p_envelope IS NULL OR octet_length(p_envelope) = 0
       OR octet_length(p_envelope) > 2097152 THEN
        RAISE EXCEPTION 'INVALID_ADMISSION_INPUT' USING ERRCODE = '22023';
    END IF;

    BEGIN
        v_envelope := convert_from(p_envelope, 'UTF8')::jsonb;
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'INVALID_ADMISSION_INPUT' USING ERRCODE = '22023';
    END;

    IF jsonb_typeof(v_envelope) IS DISTINCT FROM 'object'
       OR v_envelope->>'schema_version' IS DISTINCT FROM '1.0.0'
       OR v_envelope->>'event_id' IS DISTINCT FROM p_event::text
       OR v_envelope->>'idempotency_key' IS DISTINCT FROM p_key
       OR v_envelope->>'tenant_id' IS DISTINCT FROM p_tenant::text
       OR v_envelope->>'producer' IS DISTINCT FROM 'kalki-ingress-plane'
       OR v_envelope->>'event_type' IS DISTINCT FROM 'webhook.inbound.received'
       OR v_envelope->>'occurred_at' IS NULL
       OR v_envelope->>'payload_sha256' IS DISTINCT FROM encode(p_hash, 'hex')
       OR v_envelope->'payload' IS DISTINCT FROM p_payload
       OR v_envelope->'auth' IS NULL
       OR v_envelope->'auth'->>'algorithm' IS DISTINCT FROM 'HMAC-SHA256'
       OR COALESCE(length(v_envelope->'auth'->>'key_id'), 0) NOT BETWEEN 1 AND 128
       OR COALESCE(v_envelope->'auth'->>'signature', '') !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'INVALID_ADMISSION_INPUT' USING ERRCODE = '22023';
    END IF;

    v_reserved_units := CEIL(p_units::numeric * 6 / 5)::bigint;

    INSERT INTO webhook_settlement
        (tenant_id, idempotency_key, event_id, payload_hash, payload,
         resource_units, shard_no)
    VALUES (p_tenant, p_key, p_event, p_hash, p_payload, p_units, p_shard)
    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
    RETURNING payload_hash, event_id INTO existing_hash, existing_event;

    IF NOT FOUND THEN
        SELECT payload_hash, event_id INTO existing_hash, existing_event
          FROM webhook_settlement
         WHERE tenant_id = p_tenant AND idempotency_key = p_key;
        IF existing_hash <> p_hash OR existing_event <> p_event THEN
            RAISE EXCEPTION 'IDEMPOTENCY_KEY_PAYLOAD_MISMATCH' USING ERRCODE = '22000';
        END IF;
        RETURN 'DUPLICATE_NOOP';
    END IF;

    UPDATE tenant_capacity_shards
       SET reserved_units = reserved_units + v_reserved_units,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND shard_no = p_shard
       AND reserved_units + settled_units + v_reserved_units <= capacity_units;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CAPACITY_EXCEEDED' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO capacity_reservations
        (tenant_id, idempotency_key, shard_no, resource_units, reserved_units)
    VALUES (p_tenant, p_key, p_shard, p_units, v_reserved_units);

    INSERT INTO webhook_outbox
        (tenant_id, event_id, idempotency_key, subject, envelope)
    VALUES (p_tenant, p_event, p_key, p_subject, p_envelope);

    RETURN 'ADMITTED';
END;
$$;

CREATE OR REPLACE FUNCTION claim_execution(
    p_tenant UUID, p_key TEXT, p_worker TEXT, p_lease_seconds INTEGER DEFAULT 60
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE claimed BOOLEAN;
BEGIN
    IF p_worker IS NULL OR length(trim(p_worker)) = 0 OR length(p_worker) > 128
       OR p_lease_seconds < 30 OR p_lease_seconds > 120 THEN
        RAISE EXCEPTION 'INVALID_EXECUTION_LEASE' USING ERRCODE = '22023';
    END IF;

    UPDATE webhook_settlement
       SET status = 'EXECUTING',
           lease_owner = p_worker,
           lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant
       AND idempotency_key = p_key
       AND (
           status = 'PUBLISHED'
           OR (status = 'EXECUTING' AND lease_expires_at <= clock_timestamp())
       )
    RETURNING TRUE INTO claimed;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    RETURN claimed;
END;
$$;

CREATE OR REPLACE FUNCTION settle_execution(
    p_tenant UUID, p_key TEXT, p_worker TEXT, p_result_hash BYTEA, p_result JSONB
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE
    reservation capacity_reservations%ROWTYPE;
    existing_result_hash BYTEA;
    current_status TEXT;
    current_lease_owner TEXT;
    current_lease_expires_at TIMESTAMPTZ;
BEGIN
    IF octet_length(p_result_hash) <> 32 THEN
        RAISE EXCEPTION 'INVALID_RESULT_HASH' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO reservation
      FROM capacity_reservations
     WHERE tenant_id = p_tenant AND idempotency_key = p_key
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'RESERVATION_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    SELECT status, lease_owner, lease_expires_at
      INTO current_status, current_lease_owner, current_lease_expires_at
      FROM webhook_settlement
     WHERE tenant_id = p_tenant AND idempotency_key = p_key
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SETTLEMENT_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    SELECT result_hash INTO existing_result_hash
      FROM settlement_results
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    IF FOUND THEN
        IF existing_result_hash <> p_result_hash THEN
            RAISE EXCEPTION 'IDEMPOTENCY_KEY_RESULT_MISMATCH' USING ERRCODE = '22000';
        END IF;
        IF reservation.released_at IS NULL THEN
            RAISE EXCEPTION 'RESULT_WITH_ACTIVE_RESERVATION' USING ERRCODE = 'P0001';
        END IF;
        RETURN 'DUPLICATE_NOOP';
    END IF;

    IF current_status <> 'EXECUTING'
       OR current_lease_owner IS DISTINCT FROM p_worker
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'EXECUTION_LEASE_NOT_OWNED' USING ERRCODE = 'P0001';
    END IF;
    IF reservation.released_at IS NOT NULL THEN
        RAISE EXCEPTION 'RELEASED_RESERVATION_WITHOUT_RESULT' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO settlement_results
        (tenant_id, idempotency_key, result_hash, result)
    VALUES (p_tenant, p_key, p_result_hash, p_result);

    UPDATE tenant_capacity_shards
       SET reserved_units = reserved_units - reservation.reserved_units,
           settled_units = settled_units + reservation.resource_units,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND shard_no = reservation.shard_no
       AND reserved_units >= reservation.reserved_units;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CAPACITY_LEDGER_CORRUPTION' USING ERRCODE = 'P0001';
    END IF;

    UPDATE capacity_reservations SET released_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    UPDATE webhook_settlement
       SET status = 'EXECUTED', lease_owner = NULL, lease_expires_at = NULL,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    RETURN 'SETTLED';
END;
$$;

-- Call only after JetStream returns a PubAck. Stable Nats-Msg-Id is event_id.
CREATE OR REPLACE FUNCTION mark_outbox_published(p_tenant UUID, p_event UUID)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_outbox
       SET published_at = clock_timestamp(), attempts = attempts + 1
     WHERE tenant_id = p_tenant AND event_id = p_event
       AND published_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    UPDATE webhook_settlement
       SET status = 'PUBLISHED', updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant
       AND event_id = p_event
       AND status = 'ADMITTED';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'OUTBOX_SETTLEMENT_STATE_MISMATCH' USING ERRCODE = 'P0001';
    END IF;
    RETURN TRUE;
END;
$$;

-- Call after the JetStream consumer ACK succeeds. If this bookkeeping update
-- fails, the durable result remains safe and a redelivery is an idempotent no-op.
CREATE OR REPLACE FUNCTION mark_consumer_acked(p_tenant UUID, p_key TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_settlement s
       SET status = 'ACKED', updated_at = clock_timestamp()
     WHERE s.tenant_id = p_tenant
       AND s.idempotency_key = p_key
       AND s.status = 'EXECUTED'
       AND EXISTS (
           SELECT 1 FROM settlement_results r
            WHERE r.tenant_id = s.tenant_id
              AND r.idempotency_key = s.idempotency_key
       )
       AND EXISTS (
           SELECT 1 FROM capacity_reservations c
            WHERE c.tenant_id = s.tenant_id
              AND c.idempotency_key = s.idempotency_key
              AND c.released_at IS NOT NULL
       );
    RETURN FOUND;
END;
$$;


-- Terminal delivery failure retains the reservation for manual reconciliation.
-- It is deliberately not released automatically: an external side effect may
-- have happened before the worker lost its result/ACK path.
CREATE OR REPLACE FUNCTION mark_terminal_failure(
    p_tenant UUID, p_key TEXT, p_reason TEXT
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_settlement s
       SET status = 'FAILED',
           failure_reason = left(COALESCE(p_reason, 'terminal worker failure'), 2048),
           lease_owner = NULL,
           lease_expires_at = NULL,
           updated_at = clock_timestamp()
     WHERE s.tenant_id = p_tenant
       AND s.idempotency_key = p_key
       AND (
           s.status = 'PUBLISHED'
           OR (s.status = 'EXECUTING' AND s.lease_expires_at <= clock_timestamp())
       )
       AND NOT EXISTS (
           SELECT 1 FROM settlement_results r
            WHERE r.tenant_id = s.tenant_id
              AND r.idempotency_key = s.idempotency_key
       );
    RETURN FOUND;
END;
$$;

COMMIT;
 THEN
        RAISE EXCEPTION 'INVALID_ADMISSION_INPUT' USING ERRCODE = '22023';
    END IF;

    -- Numeric arithmetic avoids BIGINT overflow and uses exact ceiling(6/5).
    v_reserved_units := CEIL(p_units::numeric * 6 / 5)::bigint;

    INSERT INTO webhook_settlement
        (tenant_id, idempotency_key, event_id, payload_hash, payload,
         resource_units, shard_no)
    VALUES (p_tenant, p_key, p_event, p_hash, p_payload, p_units, p_shard)
    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
    RETURNING payload_hash INTO existing_hash;

    IF NOT FOUND THEN
        SELECT payload_hash INTO existing_hash
          FROM webhook_settlement
         WHERE tenant_id = p_tenant AND idempotency_key = p_key;
        IF existing_hash <> p_hash THEN
            RAISE EXCEPTION 'IDEMPOTENCY_KEY_PAYLOAD_MISMATCH' USING ERRCODE = '22000';
        END IF;
        RETURN 'DUPLICATE_NOOP';
    END IF;

    UPDATE tenant_capacity_shards
       SET reserved_units = reserved_units + v_reserved_units,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND shard_no = p_shard
       AND reserved_units + settled_units + v_reserved_units <= capacity_units;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CAPACITY_EXCEEDED' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO capacity_reservations
        (tenant_id, idempotency_key, shard_no, resource_units, reserved_units)
    VALUES (p_tenant, p_key, p_shard, p_units, v_reserved_units);

    INSERT INTO webhook_outbox
        (tenant_id, event_id, idempotency_key, subject, envelope)
    VALUES (p_tenant, p_event, p_key, p_subject, p_envelope);

    RETURN 'ADMITTED';
END;
$$;

CREATE OR REPLACE FUNCTION claim_execution(
    p_tenant UUID, p_key TEXT, p_worker TEXT, p_lease_seconds INTEGER DEFAULT 60
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE claimed BOOLEAN;
BEGIN
    IF p_worker IS NULL OR length(trim(p_worker)) = 0 OR length(p_worker) > 128
       OR p_lease_seconds < 30 OR p_lease_seconds > 120 THEN
        RAISE EXCEPTION 'INVALID_EXECUTION_LEASE' USING ERRCODE = '22023';
    END IF;

    UPDATE webhook_settlement
       SET status = 'EXECUTING',
           lease_owner = p_worker,
           lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant
       AND idempotency_key = p_key
       AND (
           status = 'PUBLISHED'
           OR (status = 'EXECUTING' AND lease_expires_at <= clock_timestamp())
       )
    RETURNING TRUE INTO claimed;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    RETURN claimed;
END;
$$;

CREATE OR REPLACE FUNCTION settle_execution(
    p_tenant UUID, p_key TEXT, p_worker TEXT, p_result_hash BYTEA, p_result JSONB
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE
    reservation capacity_reservations%ROWTYPE;
    existing_result_hash BYTEA;
    current_status TEXT;
    current_lease_owner TEXT;
    current_lease_expires_at TIMESTAMPTZ;
BEGIN
    IF octet_length(p_result_hash) <> 32 THEN
        RAISE EXCEPTION 'INVALID_RESULT_HASH' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO reservation
      FROM capacity_reservations
     WHERE tenant_id = p_tenant AND idempotency_key = p_key
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'RESERVATION_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    SELECT status, lease_owner, lease_expires_at
      INTO current_status, current_lease_owner, current_lease_expires_at
      FROM webhook_settlement
     WHERE tenant_id = p_tenant AND idempotency_key = p_key
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SETTLEMENT_NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;

    SELECT result_hash INTO existing_result_hash
      FROM settlement_results
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    IF FOUND THEN
        IF existing_result_hash <> p_result_hash THEN
            RAISE EXCEPTION 'IDEMPOTENCY_KEY_RESULT_MISMATCH' USING ERRCODE = '22000';
        END IF;
        IF reservation.released_at IS NULL THEN
            RAISE EXCEPTION 'RESULT_WITH_ACTIVE_RESERVATION' USING ERRCODE = 'P0001';
        END IF;
        RETURN 'DUPLICATE_NOOP';
    END IF;

    IF current_status <> 'EXECUTING'
       OR current_lease_owner IS DISTINCT FROM p_worker
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'EXECUTION_LEASE_NOT_OWNED' USING ERRCODE = 'P0001';
    END IF;
    IF reservation.released_at IS NOT NULL THEN
        RAISE EXCEPTION 'RELEASED_RESERVATION_WITHOUT_RESULT' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO settlement_results
        (tenant_id, idempotency_key, result_hash, result)
    VALUES (p_tenant, p_key, p_result_hash, p_result);

    UPDATE tenant_capacity_shards
       SET reserved_units = reserved_units - reservation.reserved_units,
           settled_units = settled_units + reservation.resource_units,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND shard_no = reservation.shard_no
       AND reserved_units >= reservation.reserved_units;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CAPACITY_LEDGER_CORRUPTION' USING ERRCODE = 'P0001';
    END IF;

    UPDATE capacity_reservations SET released_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    UPDATE webhook_settlement
       SET status = 'EXECUTED', lease_owner = NULL, lease_expires_at = NULL,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant AND idempotency_key = p_key;
    RETURN 'SETTLED';
END;
$$;

-- Call only after JetStream returns a PubAck. Stable Nats-Msg-Id is event_id.
CREATE OR REPLACE FUNCTION mark_outbox_published(p_tenant UUID, p_event UUID)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_outbox
       SET published_at = clock_timestamp(), attempts = attempts + 1
     WHERE tenant_id = p_tenant AND event_id = p_event
       AND published_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    UPDATE webhook_settlement
       SET status = 'PUBLISHED', updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant
       AND event_id = p_event
       AND status = 'ADMITTED';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'OUTBOX_SETTLEMENT_STATE_MISMATCH' USING ERRCODE = 'P0001';
    END IF;
    RETURN TRUE;
END;
$$;

-- Call after the JetStream consumer ACK succeeds. If this bookkeeping update
-- fails, the durable result remains safe and a redelivery is an idempotent no-op.
CREATE OR REPLACE FUNCTION mark_consumer_acked(p_tenant UUID, p_key TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_settlement s
       SET status = 'ACKED', updated_at = clock_timestamp()
     WHERE s.tenant_id = p_tenant
       AND s.idempotency_key = p_key
       AND s.status = 'EXECUTED'
       AND EXISTS (
           SELECT 1 FROM settlement_results r
            WHERE r.tenant_id = s.tenant_id
              AND r.idempotency_key = s.idempotency_key
       )
       AND EXISTS (
           SELECT 1 FROM capacity_reservations c
            WHERE c.tenant_id = s.tenant_id
              AND c.idempotency_key = s.idempotency_key
              AND c.released_at IS NOT NULL
       );
    RETURN FOUND;
END;
$$;


-- Terminal delivery failure retains the reservation for manual reconciliation.
-- It is deliberately not released automatically: an external side effect may
-- have happened before the worker lost its result/ACK path.
CREATE OR REPLACE FUNCTION mark_terminal_failure(
    p_tenant UUID, p_key TEXT, p_reason TEXT
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE webhook_settlement s
       SET status = 'FAILED',
           failure_reason = left(COALESCE(p_reason, 'terminal worker failure'), 2048),
           lease_owner = NULL,
           lease_expires_at = NULL,
           updated_at = clock_timestamp()
     WHERE s.tenant_id = p_tenant
       AND s.idempotency_key = p_key
       AND (
           s.status = 'PUBLISHED'
           OR (s.status = 'EXECUTING' AND s.lease_expires_at <= clock_timestamp())
       )
       AND NOT EXISTS (
           SELECT 1 FROM settlement_results r
            WHERE r.tenant_id = s.tenant_id
              AND r.idempotency_key = s.idempotency_key
       );
    RETURN FOUND;
END;
$$;

COMMIT;
