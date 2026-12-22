-- PCSE adapter receipt fields and full-width nonce storage.
-- This migration records a signed admission receipt; it does not authorize dispatch.
ALTER TABLE payment_outbox
    ALTER COLUMN sender_nonce TYPE numeric(20, 0)
    USING sender_nonce::numeric;

ALTER TABLE payment_outbox
    ADD COLUMN IF NOT EXISTS entity_id text,
    ADD COLUMN IF NOT EXISTS receipt_payload jsonb,
    ADD COLUMN IF NOT EXISTS receipt_digest bytea
        CHECK (receipt_digest IS NULL OR octet_length(receipt_digest) = 32),
    ADD COLUMN IF NOT EXISTS receipt_signature bytea,
    ADD COLUMN IF NOT EXISTS receipt_key_id text,
    ADD COLUMN IF NOT EXISTS state_before_hash bytea
        CHECK (state_before_hash IS NULL OR octet_length(state_before_hash) = 32),
    ADD COLUMN IF NOT EXISTS state_after_hash bytea
        CHECK (state_after_hash IS NULL OR octet_length(state_after_hash) = 32),
    ADD COLUMN IF NOT EXISTS kernel_build_hash bytea
        CHECK (kernel_build_hash IS NULL OR octet_length(kernel_build_hash) = 32),
    ADD COLUMN IF NOT EXISTS theorem_id text;

ALTER TABLE payment_outbox
    ADD CONSTRAINT payment_outbox_entity_id_nonempty
    CHECK (entity_id IS NULL OR length(entity_id) BETWEEN 1 AND 128);

CREATE INDEX IF NOT EXISTS payment_outbox_entity_created_idx
    ON payment_outbox (entity_id, created_at);
