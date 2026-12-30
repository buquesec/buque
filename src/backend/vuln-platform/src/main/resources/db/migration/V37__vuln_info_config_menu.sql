-- 漏洞信息配置独立菜单：迁移防重复权限
INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, t.code
FROM role_menu rm
CROSS JOIN (VALUES
  ('system.vuln-config'),
  ('system.vuln-config.dedupRule')
) AS t(code)
WHERE rm.menu_code IN ('system.config.dedupRule', 'system.config')
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x
    WHERE x.role_id = rm.role_id AND x.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('system.vuln-config'),
  ('system.vuln-config.dedupRule')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
    SELECT 1 FROM role_menu rm
    WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

DELETE FROM role_menu WHERE menu_code = 'system.config.dedupRule';
