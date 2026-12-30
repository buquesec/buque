-- Local mock: 4,000,000 vulnerabilities (idempotent for tool_instance_id = mock-bulk)
-- Prefer scripts/deploy/seed-vuln-400w.ps1 (batched + session tunables)

DELETE FROM vulnerability WHERE tool_instance_id = 'mock-bulk';

-- Speed up bulk load for this session
SET LOCAL synchronous_commit = off;
SET LOCAL work_mem = '256MB';

INSERT INTO vulnerability (
    title,
    severity_level,
    disposition_status,
    cve_id,
    vendor_vuln_id,
    fingerprint,
    vuln_type,
    location,
    tool_instance_id,
    external_id,
    project_asset_id,
    app_system_id,
    app_subsystem_id,
    org_unit_id,
    source_type_id,
    discovered_at,
    created_at,
    updated_at,
    closed_at
)
SELECT
    format(
        '%s-%s-%s',
        (ARRAY['SQL注入', 'XSS跨站', '弱口令', '越权访问', '敏感信息泄露', '反序列化', '命令注入', 'SSRF', '文件上传', 'CSRF'])[1 + ((g - 1) % 10)],
        (ARRAY['转账接口', '理财页面', '管理后台', '登录模块', '支付网关', '账户服务', '消息中心', '开放API'])[1 + ((g - 1) % 8)],
        g
    ),
    (ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'])[1 + ((g - 1) % 4)],
    (ARRAY['PENDING', 'IN_PROGRESS', 'FIXED', 'CLOSED', 'FALSE_POSITIVE', 'ACCEPTED'])[1 + ((g - 1) % 6)],
    CASE WHEN g % 7 = 0 THEN format('CVE-2024-%04s', (g % 9000) + 1000) ELSE NULL END,
    format('MOCK-V-%s', g),
    format('fp-mock-%s', g),
    (ARRAY['注入', '跨站脚本', '配置缺陷', '权限控制', '信息泄露', '代码执行'])[1 + ((g - 1) % 6)],
    format('/app/module/%s/line/%s', 1 + ((g - 1) % 50), 10 + ((g - 1) % 900)),
    'mock-bulk',
    format('ext-mock-%s', g),
    1 + ((g - 1) % 2),
    CASE ((g - 1) % 3) WHEN 0 THEN 1 WHEN 1 THEN 1 ELSE 2 END,
    CASE ((g - 1) % 3) WHEN 0 THEN 1 WHEN 1 THEN 2 ELSE 3 END,
    2 + ((g - 1) % 2),
    1 + ((g - 1) % 5),
    NOW() - ((g % 365) || ' days')::interval - ((g % 24) || ' hours')::interval,
    NOW() - ((g % 30) || ' days')::interval,
    NOW() - ((g % 10) || ' days')::interval,
    CASE WHEN ((g - 1) % 6) IN (3, 4, 5) THEN NOW() - ((g % 5) || ' days')::interval ELSE NULL END
FROM generate_series(1, 4000000) AS g;

SELECT setval(
    pg_get_serial_sequence('vulnerability', 'id'),
    COALESCE((SELECT MAX(id) FROM vulnerability), 1)
);

ANALYZE vulnerability;

CREATE INDEX IF NOT EXISTS idx_vuln_updated_at_desc ON vulnerability (updated_at DESC);

SELECT COUNT(*) AS mock_bulk_count FROM vulnerability WHERE tool_instance_id = 'mock-bulk';
SELECT COUNT(*) AS total_vuln_count FROM vulnerability;
