INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code
FROM (VALUES
    ('vuln.list.edit'),
    ('vuln.detail.edit')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
