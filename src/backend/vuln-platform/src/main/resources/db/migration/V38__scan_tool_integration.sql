-- 扫描工具对接：实例扩展字段 + 预置 Adapter 类型/清洗规则 + 菜单权限
ALTER TABLE tool_instance
    ADD COLUMN IF NOT EXISTS integration_method VARCHAR(32) DEFAULT 'API_PULL',
    ADD COLUMN IF NOT EXISTS sync_cursor VARCHAR(128),
    ADD COLUMN IF NOT EXISTS last_synced_at TIMESTAMPTZ;

UPDATE tool_instance SET integration_method = 'API_PULL' WHERE integration_method IS NULL;

-- 通用 SARIF / Fortify / Checkmarx / IAST / SCA 清洗配置（复用扁平字段映射）
INSERT INTO cleansing_profile (id, code, name, description)
SELECT 2, 'SARIF_DEFAULT', 'SARIF 默认清洗', '通用 SARIF 报告字段映射'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE id = 2 OR code = 'SARIF_DEFAULT');

INSERT INTO cleansing_profile (id, code, name, description)
SELECT 3, 'FORTIFY_DEFAULT', 'Fortify 默认清洗', 'Fortify SSC Issue 映射'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE id = 3 OR code = 'FORTIFY_DEFAULT');

INSERT INTO cleansing_profile (id, code, name, description)
SELECT 4, 'CHECKMARX_DEFAULT', 'Checkmarx 默认清洗', 'Checkmarx 结果映射'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE id = 4 OR code = 'CHECKMARX_DEFAULT');

INSERT INTO cleansing_profile (id, code, name, description)
SELECT 5, 'IAST_DEFAULT', 'IAST 默认清洗', 'Contrast 风格 IAST 映射'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE id = 5 OR code = 'IAST_DEFAULT');

INSERT INTO cleansing_profile (id, code, name, description)
SELECT 6, 'SCA_DEFAULT', 'SCA 默认清洗', 'Trivy / Dependency-Check 映射'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE id = 6 OR code = 'SCA_DEFAULT');

INSERT INTO mapping_rule (profile_id, source_path, target_field, transform, required_flag, sort_order)
SELECT p.id, v.source_path, v.target_field, v.transform, v.required_flag, v.sort_order
FROM cleansing_profile p
CROSS JOIN (VALUES
  ('key', 'externalId', NULL, TRUE, 10),
  ('message', 'title', NULL, TRUE, 20),
  ('severity', 'severityLevel', 'SEVERITY_UPPER', TRUE, 30),
  ('rule', 'vendorVulnId', NULL, FALSE, 40),
  ('component', 'location', NULL, FALSE, 50),
  ('type', 'vulnType', NULL, FALSE, 60),
  ('cveId', 'cveId', NULL, FALSE, 70),
  ('componentName', 'componentName', NULL, FALSE, 80),
  ('affectedVersionRange', 'affectedVersionRange', NULL, FALSE, 90),
  ('fixedVersion', 'fixedVersion', NULL, FALSE, 100),
  ('fingerprint', 'fingerprint', NULL, FALSE, 110),
  ('projectAssetId', 'projectAssetId', 'TO_LONG', FALSE, 120),
  ('appSystemId', 'appSystemId', 'TO_LONG', FALSE, 130),
  ('appSubsystemId', 'appSubsystemId', 'TO_LONG', FALSE, 140)
) AS v(source_path, target_field, transform, required_flag, sort_order)
WHERE p.code IN ('SARIF_DEFAULT', 'FORTIFY_DEFAULT', 'CHECKMARX_DEFAULT', 'IAST_DEFAULT', 'SCA_DEFAULT')
  AND NOT EXISTS (
    SELECT 1 FROM mapping_rule mr
    WHERE mr.profile_id = p.id AND mr.source_path = v.source_path AND mr.target_field = v.target_field
  );

-- source_type: 1=SAST 假定已存在；查 SCA/IAST id
INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'SARIF', 'SARIF 通用导入', 'sarif', st.id, NOW()
FROM source_type st WHERE st.code = 'SAST'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'SARIF');

INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'FORTIFY', 'Fortify SSC', 'fortify', st.id, NOW()
FROM source_type st WHERE st.code = 'SAST'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'FORTIFY');

INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'CHECKMARX', 'Checkmarx', 'checkmarx', st.id, NOW()
FROM source_type st WHERE st.code = 'SAST'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'CHECKMARX');

INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'CONTRAST_IAST', 'Contrast IAST', 'contrast-iast', st.id, NOW()
FROM source_type st WHERE st.code = 'IAST'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'CONTRAST_IAST');

INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'TRIVY_SCA', 'Trivy / Dependency-Check SCA', 'trivy-sca', st.id, NOW()
FROM source_type st WHERE st.code = 'SCA'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'TRIVY_SCA');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'sarif-01', 'SARIF 文件导入', tt.id, NULL, cp.id, 'ACTIVE', '{}'::jsonb, 'FILE_IMPORT', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'SARIF' AND cp.code = 'SARIF_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'sarif-01');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'fortify-01', 'Fortify SSC 示例', tt.id, 'https://fortify.example.com', cp.id, 'ACTIVE',
       '{"username":"","password":"","projectVersionIds":[]}'::jsonb, 'API_PULL', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'FORTIFY' AND cp.code = 'FORTIFY_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'fortify-01');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'checkmarx-01', 'Checkmarx 示例', tt.id, 'https://checkmarx.example.com', cp.id, 'ACTIVE',
       '{"apiVersion":"rest","scanId":""}'::jsonb, 'API_PULL', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'CHECKMARX' AND cp.code = 'CHECKMARX_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'checkmarx-01');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'iast-01', 'IAST Webhook 示例', tt.id, 'https://contrast.example.com', cp.id, 'ACTIVE',
       '{"apiKey":"","orgId":"","appId":"","webhookSecret":""}'::jsonb, 'WEBHOOK', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'CONTRAST_IAST' AND cp.code = 'IAST_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'iast-01');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'trivy-01', 'Trivy SCA 文件导入', tt.id, NULL, cp.id, 'ACTIVE', '{}'::jsonb, 'FILE_IMPORT', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'TRIVY_SCA' AND cp.code = 'SCA_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'trivy-01');

-- 菜单：工具实例管理
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('discovery.tools'),
  ('discovery.tools.edit'),
  ('discovery.tools.test'),
  ('discovery.tools.import')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

SELECT setval('cleansing_profile_id_seq', (SELECT MAX(id) FROM cleansing_profile));
SELECT setval('mapping_rule_id_seq', (SELECT MAX(id) FROM mapping_rule));
SELECT setval('tool_type_id_seq', (SELECT MAX(id) FROM tool_type));
SELECT setval('tool_instance_id_seq', (SELECT MAX(id) FROM tool_instance));
