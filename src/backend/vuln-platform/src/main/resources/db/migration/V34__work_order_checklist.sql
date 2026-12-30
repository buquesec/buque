-- 工单发起时固化的漏洞整改清单（xlsx 文件名，不随后续状态变更）
ALTER TABLE work_order ADD COLUMN IF NOT EXISTS checklist_file_name VARCHAR(255);
ALTER TABLE work_order ADD COLUMN IF NOT EXISTS checklist_generated_at TIMESTAMPTZ;
