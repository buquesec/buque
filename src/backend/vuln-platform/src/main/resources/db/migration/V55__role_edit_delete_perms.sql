-- 角色权限页：修改 / 删除角色按钮
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('system.roles.edit'),
  ('system.roles.delete')
) AS t(code)
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code IN ('system.roles.create', 'system.roles')
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.id AND x.menu_code = t.code
  );
