-- 任务门禁：条件与/或 + 独立菜单权限
ALTER TABLE task_gate_policy
  ADD COLUMN IF NOT EXISTS fail_combine VARCHAR(8) NOT NULL DEFAULT 'OR';

UPDATE task_gate_policy
SET fail_rules = (
  SELECT COALESCE(jsonb_agg(
    CASE
      WHEN (elem ? 'type') THEN elem
      ELSE elem || jsonb_build_object('type', 'SEVERITY_COUNT')
    END
  ), '[]'::jsonb)
  FROM jsonb_array_elements(COALESCE(fail_rules, '[]'::jsonb)) AS elem
)
WHERE fail_rules IS NOT NULL;

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('discovery.gate'),
  ('discovery.gate.manage')
) AS t(code)
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id
        AND rm.menu_code IN ('discovery.tasks', 'system.vuln-config.gatePolicy', 'discovery.gate')
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.id AND x.menu_code = t.code
  );
