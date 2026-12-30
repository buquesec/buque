-- 已发布版本把登录页和顶栏读到的版本号写成该版。本版把报告、附件、证明、Logo 改存对象存储，不改业务表。
UPDATE system_config
SET product_version = '0.1.13',
    updated_at = NOW()
WHERE id = 1;
