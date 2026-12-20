CREATE TABLE IF NOT EXISTS webhook_events (
    event_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'accepted'
        CHECK (status IN ('accepted', 'published', 'completed', 'failed')),
    result_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    UNIQUE (tenant, idempotency_key)
);

CREATE TABLE IF NOT EXISTS webhook_outbox (
    event_id TEXT PRIMARY KEY REFERENCES webhook_events(event_id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS webhook_outbox_ready
    ON webhook_outbox (available_at)
    WHERE published_at IS NULL;

CREATE INDEX IF NOT EXISTS webhook_events_status
    ON webhook_events (status, created_at);
