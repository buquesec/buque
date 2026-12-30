-- 总体态势菜单：授予已有漏洞列表权限的角色及平台管理员

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT r.role_id, 'workbench.posture'
FROM role_menu r
WHERE r.menu_code = 'vuln.list'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.role_id AND x.menu_code = 'workbench.posture'
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'workbench.posture'
FROM role r
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = 'workbench.posture'
  );
