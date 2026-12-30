-- 任务门禁策略 + 任务/同步作业结论
CREATE TABLE task_gate_policy (
  id BIGSERIAL PRIMARY KEY,
  name VARCHAR(256) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  scope_type VARCHAR(32),
  scope_id BIGINT,
  repo_url VARCHAR(1024),
  repo_branch VARCHAR(256),
  effective_from TIMESTAMPTZ,
  effective_to TIMESTAMPTZ,
  count_scope VARCHAR(32) NOT NULL DEFAULT 'PENDING',
  honor_baseline BOOLEAN NOT NULL DEFAULT TRUE,
  honor_whitelist BOOLEAN NOT NULL DEFAULT TRUE,
  fail_rules JSONB NOT NULL DEFAULT '[{"severities":["CRITICAL"],"gt":0}]'::jsonb,
  created_by BIGINT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_task_gate_policy_enabled ON task_gate_policy (enabled);

ALTER TABLE scan_task ADD COLUMN gate_result VARCHAR(16);
ALTER TABLE scan_task ADD COLUMN gate_policy_id BIGINT;
ALTER TABLE scan_task ADD COLUMN gate_reason VARCHAR(512);
ALTER TABLE scan_task ADD COLUMN gate_hit_count INT;
ALTER TABLE scan_task ADD COLUMN gate_evaluated_at TIMESTAMPTZ;

ALTER TABLE sync_job ADD COLUMN gate_result VARCHAR(16);
ALTER TABLE sync_job ADD COLUMN gate_policy_id BIGINT;
ALTER TABLE sync_job ADD COLUMN gate_reason VARCHAR(512);
ALTER TABLE sync_job ADD COLUMN gate_hit_count INT;
ALTER TABLE sync_job ADD COLUMN gate_evaluated_at TIMESTAMPTZ;

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'system.vuln-config.gatePolicy'
FROM role r
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = 'system.vuln-config'
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x
    WHERE x.role_id = r.id AND x.menu_code = 'system.vuln-config.gatePolicy'
  );
