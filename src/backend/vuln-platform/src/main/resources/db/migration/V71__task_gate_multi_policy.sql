-- 任务门禁：匹配到的多条策略都评估；结论字段加长并记录策略 id 列表
ALTER TABLE scan_task
  ALTER COLUMN gate_reason TYPE VARCHAR(2048);
ALTER TABLE sync_job
  ALTER COLUMN gate_reason TYPE VARCHAR(2048);

ALTER TABLE scan_task
  ADD COLUMN IF NOT EXISTS gate_policy_ids JSONB;
ALTER TABLE sync_job
  ADD COLUMN IF NOT EXISTS gate_policy_ids JSONB;

UPDATE scan_task
SET gate_policy_ids = jsonb_build_array(gate_policy_id)
WHERE gate_policy_id IS NOT NULL
  AND gate_policy_ids IS NULL;

UPDATE sync_job
SET gate_policy_ids = jsonb_build_array(gate_policy_id)
WHERE gate_policy_id IS NOT NULL
  AND gate_policy_ids IS NULL;
