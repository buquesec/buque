-- Ensure list disposition / forceDisposition exist for roles with vuln.list
INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, t.code
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list') r
CROSS JOIN (VALUES
    ('vuln.list.disposition'),
    ('vuln.list.forceDisposition')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = t.code
);
