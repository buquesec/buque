-- 标记 Sonar 演示实例，避免对未启动的本机 9000 做硬探测报错
UPDATE tool_instance
SET auth_config = COALESCE(auth_config, '{}'::jsonb) || '{"demo":true,"token":"demo"}'::jsonb,
    name = CASE WHEN name LIKE '%演示%' THEN name ELSE name || '（演示）' END,
    updated_at = NOW()
WHERE code = 'sonar-01';
