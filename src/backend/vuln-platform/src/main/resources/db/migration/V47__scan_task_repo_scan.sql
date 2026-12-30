-- 平台代跑扫描：仓库与阶段信息
ALTER TABLE scan_task
    ADD COLUMN IF NOT EXISTS repo_type VARCHAR(16),
    ADD COLUMN IF NOT EXISTS repo_url VARCHAR(1024),
    ADD COLUMN IF NOT EXISTS repo_branch VARCHAR(256),
    ADD COLUMN IF NOT EXISTS sonar_project_key VARCHAR(256),
    ADD COLUMN IF NOT EXISTS scan_phase VARCHAR(32),
    ADD COLUMN IF NOT EXISTS workspace_path VARCHAR(1024);

CREATE INDEX IF NOT EXISTS idx_scan_task_scan_phase ON scan_task(scan_phase);
CREATE INDEX IF NOT EXISTS idx_scan_task_sonar_key ON scan_task(sonar_project_key);
