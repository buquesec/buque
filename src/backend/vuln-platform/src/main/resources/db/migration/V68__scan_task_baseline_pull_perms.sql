-- 任务列表：加入安全基线、拉取同步
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('discovery.tasks.baseline'),
  ('discovery.tasks.pull')
) AS t(code)
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = 'discovery.tasks'
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.id AND x.menu_code = t.code
  );
