CREATE TABLE IF NOT EXISTS resource_allocation_runs (
    request_id VARCHAR(128) PRIMARY KEY,
    payload_sha256 CHAR(64) NOT NULL,
    request_payload JSONB NOT NULL,
    result_payload JSONB NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('OPTIMAL', 'INFEASIBLE')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_resource_allocation_runs_created_at
    ON resource_allocation_runs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_resource_allocation_runs_status
    ON resource_allocation_runs (status);
