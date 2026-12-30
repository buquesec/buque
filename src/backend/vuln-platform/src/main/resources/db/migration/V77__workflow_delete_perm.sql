-- 流程管理：删除流程按钮
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'system.workflows.delete'
FROM role r
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id
        AND rm.menu_code IN ('system.workflows', 'system.workflows.create', 'system.workflows.edit')
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x
    WHERE x.role_id = r.id AND x.menu_code = 'system.workflows.delete'
  );
