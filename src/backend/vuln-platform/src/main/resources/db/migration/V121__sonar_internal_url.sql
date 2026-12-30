-- 新安装的演示地址指向同一套编排里的 Sonar。已经改过的地址不动。
UPDATE tool_instance
SET base_url = 'http://sonarqube:9000',
    updated_at = NOW()
WHERE code = 'sonar-01'
  AND base_url IN ('http://127.0.0.1:9000', 'http://localhost:9000');
