-- 已发布版本把登录页和顶栏读到的版本号写成该版。0.1.9、0.1.10 未单独发布，这次随 0.1.11 一起改。
UPDATE system_config
SET product_version = '0.1.11',
    updated_at = NOW()
WHERE id = 1;
