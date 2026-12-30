-- Expand role menus from module-level to page + button level
DELETE FROM role_menu;

-- PLATFORM_ADMIN: all pages + buttons
INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code FROM (VALUES
  ('vuln.list'),('vuln.list.create'),('vuln.list.batch'),('vuln.list.disposition'),
  ('vuln.entry'),('vuln.entry.save'),
  ('vuln.detail'),('vuln.detail.disposition'),
  ('asset.projects'),('asset.projects.create'),('asset.projects.edit'),
  ('asset.app-systems'),('asset.app-systems.create'),('asset.app-systems.edit'),
  ('asset.app-subsystems'),('asset.app-subsystems.create'),('asset.app-subsystems.edit'),
  ('discovery.tasks'),('discovery.tasks.sync'),
  ('discovery.compare'),('discovery.compare.run'),
  ('discovery.sync'),('discovery.sync.run'),
  ('profile.security'),('profile.security.query'),
  ('system.org'),('system.org.create'),('system.org.edit'),
  ('system.users'),('system.users.create'),('system.users.edit'),('system.users.status'),
  ('system.roles'),('system.roles.create'),('system.roles.config'),
  ('system.account'),('system.account.password')
) AS t(code);

-- APP_OWNER / SUBSYSTEM_OWNER: business pages + buttons, no system admin
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, code FROM (VALUES (2), (3)) AS r(id)
CROSS JOIN (VALUES
  ('vuln.list'),('vuln.list.create'),('vuln.list.batch'),('vuln.list.disposition'),
  ('vuln.entry'),('vuln.entry.save'),
  ('vuln.detail'),('vuln.detail.disposition'),
  ('asset.projects'),('asset.projects.create'),('asset.projects.edit'),
  ('asset.app-systems'),('asset.app-systems.create'),('asset.app-systems.edit'),
  ('asset.app-subsystems'),('asset.app-subsystems.create'),('asset.app-subsystems.edit'),
  ('discovery.tasks'),('discovery.tasks.sync'),
  ('discovery.compare'),('discovery.compare.run'),
  ('discovery.sync'),('discovery.sync.run'),
  ('profile.security'),('profile.security.query')
) AS t(code);
