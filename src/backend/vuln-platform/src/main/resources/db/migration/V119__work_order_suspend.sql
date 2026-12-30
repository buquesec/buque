ALTER TABLE work_order
    ADD COLUMN IF NOT EXISTS suspended BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS suspend_remark VARCHAR(1000),
    ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS suspended_by BIGINT,
    ADD COLUMN IF NOT EXISTS resume_plan VARCHAR(16),
    ADD COLUMN IF NOT EXISTS resume_due_on DATE,
    ADD COLUMN IF NOT EXISTS suspend_extended_days INTEGER NOT NULL DEFAULT 0;

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS sla_due_original DATE,
    ADD COLUMN IF NOT EXISTS sla_on_hold BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_work_order_suspended
    ON work_order (suspended)
    WHERE status = 'ACTIVE' AND suspended = TRUE;
