DO $$
DECLARE
    tenant UUID := '11111111-1111-4111-8111-111111111111';
    event_one UUID := '00000000-0000-4000-8000-000000000001';
    event_two UUID := '00000000-0000-4000-8000-000000000002';
    payload_hash BYTEA := decode(repeat('ab', 32), 'hex');
    result_hash BYTEA := decode(repeat('cd', 32), 'hex');
    outcome TEXT;
BEGIN
    INSERT INTO tenant_capacity_shards
        (tenant_id, shard_no, capacity_units, reserved_units, settled_units)
    SELECT tenant, shard_no, CASE WHEN shard_no = 0 THEN 2 ELSE 0 END, 0, 0
      FROM generate_series(0, 63) AS gs(shard_no);

    outcome := admit_and_stage(
        tenant, 'idem-key-000000000001', event_one, payload_hash,
        '{"task":"test"}'::jsonb, 1::bigint, 0::smallint, 'egress.api.test',
        '{"schema_version":"1.0.0","event_type":"egress.api.requested"}'::jsonb
    );
    IF outcome <> 'ADMITTED' THEN
        RAISE EXCEPTION 'expected ADMITTED, got %', outcome;
    END IF;

    IF (SELECT reserved_units FROM tenant_capacity_shards
         WHERE tenant_id = tenant AND shard_no = 0) <> 2 THEN
        RAISE EXCEPTION '1.2x reservation must round 1 resource unit up to 2';
    END IF;

    outcome := admit_and_stage(
        tenant, 'idem-key-000000000001', event_one, payload_hash,
        '{"task":"test"}'::jsonb, 1::bigint, 0::smallint, 'egress.api.test',
        '{"schema_version":"1.0.0","event_type":"egress.api.requested"}'::jsonb
    );
    IF outcome <> 'DUPLICATE_NOOP' THEN
        RAISE EXCEPTION 'expected duplicate no-op, got %', outcome;
    END IF;

    BEGIN
        PERFORM admit_and_stage(
            tenant, 'idem-key-000000000001', event_one,
            decode(repeat('ee', 32), 'hex'), '{"task":"tampered"}'::jsonb,
            1::bigint, 0::smallint, 'egress.api.test', '{"schema_version":"1.0.0"}'::jsonb
        );
        RAISE EXCEPTION 'expected idempotency payload mismatch' USING ERRCODE = 'P0003';
    EXCEPTION WHEN SQLSTATE '22000' THEN
        NULL;
    END;

    BEGIN
        PERFORM admit_and_stage(
            tenant, 'idem-key-000000000002', event_two,
            decode(repeat('ff', 32), 'hex'), '{"task":"over-capacity"}'::jsonb,
            1::bigint, 0::smallint, 'egress.api.test', '{"schema_version":"1.0.0"}'::jsonb
        );
        RAISE EXCEPTION 'expected capacity rejection' USING ERRCODE = 'P0003';
    EXCEPTION WHEN SQLSTATE 'P0001' THEN
        NULL;
    END;

    IF NOT mark_outbox_published(tenant, event_one) THEN
        RAISE EXCEPTION 'outbox publish mark failed';
    END IF;
    IF mark_outbox_published(tenant, event_one) THEN
        RAISE EXCEPTION 'outbox publish mark was not idempotent';
    END IF;
    IF (SELECT status FROM webhook_settlement
         WHERE tenant_id = tenant AND idempotency_key = 'idem-key-000000000001') <> 'PUBLISHED' THEN
        RAISE EXCEPTION 'publish state transition missing';
    END IF;

    outcome := settle_execution(
        tenant, 'idem-key-000000000001', result_hash,
        '{"status":"ok"}'::jsonb
    );
    IF outcome <> 'SETTLED' THEN
        RAISE EXCEPTION 'expected SETTLED, got %', outcome;
    END IF;

    IF (SELECT reserved_units FROM tenant_capacity_shards
         WHERE tenant_id = tenant AND shard_no = 0) <> 0 THEN
        RAISE EXCEPTION 'reservation was not released exactly once';
    END IF;
    IF (SELECT settled_units FROM tenant_capacity_shards
         WHERE tenant_id = tenant AND shard_no = 0) <> 1 THEN
        RAISE EXCEPTION 'actual resource usage was not settled';
    END IF;

    outcome := settle_execution(
        tenant, 'idem-key-000000000001', result_hash,
        '{"status":"ok"}'::jsonb
    );
    IF outcome <> 'DUPLICATE_NOOP' THEN
        RAISE EXCEPTION 'expected settlement duplicate no-op, got %', outcome;
    END IF;

    IF NOT mark_consumer_acked(tenant, 'idem-key-000000000001') THEN
        RAISE EXCEPTION 'consumer ACK state transition failed';
    END IF;
    IF mark_consumer_acked(tenant, 'idem-key-000000000001') THEN
        RAISE EXCEPTION 'consumer ACK state transition was not idempotent';
    END IF;

    IF (SELECT status FROM webhook_settlement
         WHERE tenant_id = tenant AND idempotency_key = 'idem-key-000000000001') <> 'ACKED' THEN
        RAISE EXCEPTION 'ACKED state transition missing';
    END IF;
    IF (SELECT count(*) FROM settlement_results
         WHERE tenant_id = tenant AND idempotency_key = 'idem-key-000000000001') <> 1 THEN
        RAISE EXCEPTION 'settlement result count mismatch';
    END IF;
END;
$$;
