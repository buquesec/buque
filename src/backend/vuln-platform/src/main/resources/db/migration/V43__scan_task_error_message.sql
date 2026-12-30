-- 任务列表：异常原因
ALTER TABLE scan_task
    ADD COLUMN IF NOT EXISTS error_message TEXT;
