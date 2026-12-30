-- 演示：给已有资产漏洞补编号，写入监管台账并建立命中

UPDATE vulnerability
SET cve_id = COALESCE(NULLIF(TRIM(cve_id), ''), 'CVE-2021-44228')
WHERE id = 1 AND deleted_at IS NULL;

UPDATE vulnerability
SET cnvd_id = COALESCE(NULLIF(TRIM(cnvd_id), ''), 'CNVD-2021-10543')
WHERE id = 2 AND deleted_at IS NULL;

INSERT INTO regulatory_vuln (
    reg_no, title, cve_id, cnvd_id, cnnvd_id, vendor_vuln_id,
    agency, source_type, doc_no, notice_name, issued_at, severity, vuln_type,
    affected_component, affected_version_range, investigate_deadline, fix_deadline,
    apply_year, batch_label, investigate_scope, remediation_req, reference_url, status
)
SELECT * FROM (VALUES
    ('REG-2021-LOG4J', 'Apache Log4j 远程代码执行', 'CVE-2021-44228', NULL, NULL, 'FV-10001',
     'PBOC', 'TWO_HIGH_ONE_WEAK', '银保监发〔2021〕xx 号', 'Log4j 专项排查', DATE '2021-12-15', 'CRITICAL', '组件 RCE',
     'log4j-core', '>=2.0.0,<2.17.0', DATE '2021-12-20', DATE '2022-01-15',
     2021, '2021 两高一弱', '互联网暴露及内部系统中间件', '升级至 2.17.1 及以上并复核 JNDI',
     'https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'ACTIVE'),
    ('REG-2021-XSS', '理财渠道跨站脚本', NULL, 'CNVD-2021-10543', NULL, 'FV-10002',
     'CAC', 'NOTICE', '网信办函〔2021〕18 号', 'Web 安全通报', DATE '2021-06-01', 'MEDIUM', '跨站脚本',
     '理财前端', NULL, DATE '2021-06-20', DATE '2021-07-15',
     2021, '2021 通报', '对客门户与理财页面', '输出编码并启用 CSP',
     NULL, 'ACTIVE'),
    ('REG-2024-WEAK', '管理后台弱口令专项', NULL, NULL, NULL, 'FV-10003',
     'NFRA', 'SPECIAL_CHECK', NULL, '2024 一季度通报', DATE '2024-03-01', 'HIGH', '弱口令',
     NULL, NULL, DATE '2024-03-20', DATE '2024-04-15',
     2024, '2024 一季度', '对外管理端与测试环境', '禁用默认口令并启用多因素',
     NULL, 'ACTIVE'),
    ('REG-2024-CSRF', '理财提交跨站请求伪造', NULL, NULL, NULL, 'FV-10004',
     'MIIT', 'SELF_CHECK', NULL, '2024 自查整改', DATE '2024-05-08', 'MEDIUM', 'CSRF',
     '理财提交接口', NULL, DATE '2024-05-30', DATE '2024-06-30',
     2024, '2024 自查', '对客交易提交链路', '增加 CSRF Token 与二次确认',
     NULL, 'ACTIVE'),
    ('REG-2025-SPRING', 'Spring Cloud Gateway SPEL 注入', 'CVE-2022-22947', NULL, NULL, NULL,
     'MPS', 'ONSITE', NULL, '2025 现场检查清单', DATE '2025-03-12', 'HIGH', '组件 RCE',
     'spring-cloud-gateway', '<3.1.1', DATE '2025-03-31', DATE '2025-04-30',
     2025, '2025 现场检查', '微服务网关', '升级并关闭 SPEL 表达式解析',
     'https://nvd.nist.gov/vuln/detail/CVE-2022-22947', 'ACTIVE')
) AS t(
    reg_no, title, cve_id, cnvd_id, cnnvd_id, vendor_vuln_id,
    agency, source_type, doc_no, notice_name, issued_at, severity, vuln_type,
    affected_component, affected_version_range, investigate_deadline, fix_deadline,
    apply_year, batch_label, investigate_scope, remediation_req, reference_url, status
)
WHERE NOT EXISTS (
    SELECT 1 FROM regulatory_vuln r WHERE r.reg_no = t.reg_no
);

INSERT INTO regulatory_vuln_hit (regulatory_id, vulnerability_id, match_type, created_at)
SELECT r.id, v.id, t.match_type, NOW()
FROM (VALUES
    ('REG-2021-LOG4J', 1::bigint, 'CVE'),
    ('REG-2021-XSS', 2::bigint, 'CNVD'),
    ('REG-2024-WEAK', 3::bigint, 'VENDOR'),
    ('REG-2024-CSRF', 4::bigint, 'VENDOR')
) AS t(reg_no, vuln_id, match_type)
JOIN regulatory_vuln r ON r.reg_no = t.reg_no
JOIN vulnerability v ON v.id = t.vuln_id AND v.deleted_at IS NULL
WHERE NOT EXISTS (
    SELECT 1 FROM regulatory_vuln_hit h
    WHERE h.regulatory_id = r.id AND h.vulnerability_id = v.id
);

UPDATE vulnerability v
SET is_regulatory = TRUE,
    regulatory_source = s.source_type
FROM (
    SELECT DISTINCT ON (h.vulnerability_id)
           h.vulnerability_id,
           r.source_type
    FROM regulatory_vuln_hit h
    JOIN regulatory_vuln r ON r.id = h.regulatory_id
    ORDER BY h.vulnerability_id, r.issued_at DESC NULLS LAST, r.id DESC
) s
WHERE v.id = s.vulnerability_id;
