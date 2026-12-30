-- 系统信息配置：漏洞防重复规则维护权限
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'system.config.dedupRule'
FROM role r
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
    SELECT 1 FROM role_menu rm
    WHERE rm.role_id = r.id AND rm.menu_code = 'system.config.dedupRule'
  );

UPDATE ingest_skip_rule
SET name = '同子系统业务键去重',
    updated_at = NOW()
WHERE id = 1
  AND (name IS NULL OR name = '同子系统第三方编号去重');
