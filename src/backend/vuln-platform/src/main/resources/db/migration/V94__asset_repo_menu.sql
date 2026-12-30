-- 仓库地址管理仅授予平台管理员。其他角色不分配，避免看到彼此的仓库地址。

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, c.menu_code
FROM role r
CROSS JOIN (VALUES ('asset.repos'), ('asset.repos.import')) AS c(menu_code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = c.menu_code
  );
