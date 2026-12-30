-- 仓库地址管理的编辑权限，仅授予平台管理员。

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'asset.repos.edit'
FROM role r
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = 'asset.repos.edit'
  );
