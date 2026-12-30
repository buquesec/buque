-- Soft delete + permission codes for delete / force disposition

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_vuln_deleted_at ON vulnerability (deleted_at)
    WHERE deleted_at IS NULL;

-- Roles that can change status also get forceDisposition (admin can revoke in UI)
INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, 'vuln.list.forceDisposition'
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list.disposition') r
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = 'vuln.list.forceDisposition'
);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, 'vuln.detail.forceDisposition'
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code IN ('vuln.detail.disposition', 'vuln.list.disposition')) r
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = 'vuln.detail.forceDisposition'
);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, 'vuln.detail.disposition'
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list.disposition') r
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = 'vuln.detail.disposition'
);

-- Delete: default only PLATFORM_ADMIN (role_id = 1); others grant via 角色权限 UI
INSERT INTO role_menu (role_id, menu_code)
SELECT 1, t.code
FROM (VALUES ('vuln.list.delete'), ('vuln.detail.delete')) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
