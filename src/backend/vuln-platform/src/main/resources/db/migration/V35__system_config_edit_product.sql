-- 系统信息配置：允许修改产品名称/版本/简介
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'system.config.editProduct'
FROM role r
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
    SELECT 1 FROM role_menu rm
    WHERE rm.role_id = r.id AND rm.menu_code = 'system.config.editProduct'
  );
