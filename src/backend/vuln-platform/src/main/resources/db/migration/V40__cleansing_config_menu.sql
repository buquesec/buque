-- 清洗映射配置菜单与权限
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('discovery.cleansing'),
  ('discovery.cleansing.edit')
) AS t(code)
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = 'discovery.tools'
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.id AND x.menu_code = t.code
  );
