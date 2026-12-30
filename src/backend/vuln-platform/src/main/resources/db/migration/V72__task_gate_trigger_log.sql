-- 门禁策略触发日志：策略不通过时记一条，用于次数统计与追溯
CREATE TABLE task_gate_trigger_log (
  id BIGSERIAL PRIMARY KEY,
  policy_id BIGINT NOT NULL REFERENCES task_gate_policy(id) ON DELETE CASCADE,
  scan_task_id BIGINT,
  sync_job_id BIGINT,
  task_name VARCHAR(256),
  triggered_at TIMESTAMPTZ NOT NULL,
  result VARCHAR(16) NOT NULL DEFAULT 'FAIL',
  reason VARCHAR(2048),
  hit_count INTEGER NOT NULL DEFAULT 0,
  count_scope VARCHAR(32)
);

CREATE INDEX idx_task_gate_trigger_policy_time
  ON task_gate_trigger_log (policy_id, triggered_at DESC);

INSERT INTO task_gate_trigger_log (
  policy_id, scan_task_id, sync_job_id, task_name, triggered_at, result, reason, hit_count
)
SELECT
  t.gate_policy_id,
  t.id,
  (SELECT s.id FROM sync_job s WHERE s.scan_task_id = t.id ORDER BY s.id DESC LIMIT 1),
  t.name,
  COALESCE(t.gate_evaluated_at, t.finished_at, t.created_at),
  'FAIL',
  t.gate_reason,
  COALESCE(t.gate_hit_count, 0)
FROM scan_task t
WHERE t.gate_result = 'FAIL'
  AND t.gate_policy_id IS NOT NULL;
