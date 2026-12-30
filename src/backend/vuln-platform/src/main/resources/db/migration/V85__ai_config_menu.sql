-- Grant model-connect page to admins and roles that already have system config
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
    ('system.ai-config'),
    ('system.ai-config.edit')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, t.code
FROM role_menu rm
CROSS JOIN (VALUES
    ('system.ai-config'),
    ('system.ai-config.edit')
) AS t(code)
WHERE rm.menu_code IN ('system.config', 'system.config.editProduct')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = t.code
  );
