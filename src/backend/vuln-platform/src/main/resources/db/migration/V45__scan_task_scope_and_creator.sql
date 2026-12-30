-- 任务列表筛选：创建人、项目/系统/子系统归属
ALTER TABLE scan_task
    ADD COLUMN IF NOT EXISTS created_by BIGINT,
    ADD COLUMN IF NOT EXISTS project_asset_id BIGINT,
    ADD COLUMN IF NOT EXISTS app_system_id BIGINT,
    ADD COLUMN IF NOT EXISTS app_subsystem_id BIGINT;

CREATE INDEX IF NOT EXISTS idx_scan_task_created_by ON scan_task(created_by);
CREATE INDEX IF NOT EXISTS idx_scan_task_project ON scan_task(project_asset_id);
CREATE INDEX IF NOT EXISTS idx_scan_task_system ON scan_task(app_system_id);
CREATE INDEX IF NOT EXISTS idx_scan_task_subsystem ON scan_task(app_subsystem_id);
CREATE INDEX IF NOT EXISTS idx_scan_task_created_at ON scan_task(created_at);
