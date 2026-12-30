-- 已发布版本把登录页和顶栏读到的版本号写成该版。本版只改侧栏显示，不改业务表。
UPDATE system_config
SET product_version = '0.1.12',
    updated_at = NOW()
WHERE id = 1;
