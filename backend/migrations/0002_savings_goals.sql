-- INFINITY FUSED: persistent savings goals
-- Apply after the existing users table is present. This migration is additive and non-destructive.
CREATE TABLE IF NOT EXISTS savings_goals (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title VARCHAR(120) NOT NULL,
  target_minor BIGINT NOT NULL CHECK (target_minor > 0),
  current_minor BIGINT NOT NULL DEFAULT 0 CHECK (current_minor >= 0 AND current_minor <= target_minor),
  currency VARCHAR(3) NOT NULL DEFAULT 'MUR' CHECK (currency ~ '^[A-Z]{3}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_savings_goals_user_id ON savings_goals(user_id);
