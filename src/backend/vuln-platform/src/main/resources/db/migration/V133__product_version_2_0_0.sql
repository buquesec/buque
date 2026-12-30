-- 已发布版本把登录页和顶栏读到的版本号写成该版。2.0.0 起公开完整源码，许可改为 Apache-2.0。
UPDATE system_config
SET product_version = '2.0.0',
    updated_at = NOW()
WHERE id = 1;
