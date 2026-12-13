CREATE TABLE IF NOT EXISTS hitl_approvals (
    id UUID PRIMARY KEY,
    task_id TEXT NOT NULL,
    agent_sub TEXT NOT NULL,
    method TEXT NOT NULL,
    route_path TEXT NOT NULL,
    redacted_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reviewer TEXT,
    decision_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_hitl_approvals_task_status
    ON hitl_approvals (task_id, status);

CREATE TABLE IF NOT EXISTS cra_audit_ledger (
    seq BIGSERIAL PRIMARY KEY,
    id UUID UNIQUE NOT NULL,
    task_id TEXT NOT NULL,
    agent_sub TEXT NOT NULL,
    route_path TEXT NOT NULL,
    decision TEXT NOT NULL,
    redacted_categories TEXT[] NOT NULL DEFAULT '{}',
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    latency_ms DOUBLE PRECISION NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cra_audit_task_created
    ON cra_audit_ledger (task_id, created_at DESC);