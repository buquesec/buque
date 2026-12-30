ALTER TABLE scan_task
    ADD COLUMN IF NOT EXISTS last_handled_by BIGINT,
    ADD COLUMN IF NOT EXISTS last_handled_at TIMESTAMPTZ;

UPDATE scan_task
SET last_handled_by = created_by,
    last_handled_at = COALESCE(finished_at, started_at, created_at)
WHERE last_handled_by IS NULL AND created_by IS NOT NULL;
