INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code
FROM (VALUES
    ('asset.projects.import'),
    ('asset.app-systems.import'),
    ('asset.app-subsystems.import')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
