-- 监管漏洞导出报告权限：有台账查看/维护或报告中心的角色可生成
INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'vuln.regulatory.export'
FROM role_menu rm
WHERE rm.menu_code IN ('vuln.regulatory', 'vuln.regulatory.manage', 'vuln.report')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'vuln.regulatory.export'
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'vuln.report'
FROM role_menu rm
WHERE rm.menu_code IN ('vuln.regulatory', 'vuln.regulatory.manage', 'vuln.regulatory.export')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'vuln.report'
  );
