INSERT INTO cleansing_profile (code, name, description)
SELECT 'DT_DEFAULT', 'Dependency-Track 默认清洗', '模块项目的组件漏洞映射到 SCA 字段'
WHERE NOT EXISTS (SELECT 1 FROM cleansing_profile WHERE code = 'DT_DEFAULT');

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
  ('sourceTypeCode', 'sourceTypeCode', NULL, FALSE, 70),
  ('cveId', 'cveId', NULL, FALSE, 80),
  ('ghsaId', 'ghsaId', NULL, FALSE, 90),
  ('componentName', 'componentName', NULL, FALSE, 100),
  ('affectedVersionRange', 'affectedVersionRange', NULL, FALSE, 110),
  ('fixedVersion', 'fixedVersion', NULL, FALSE, 120),
  ('fingerprint', 'fingerprint', NULL, FALSE, 130),
  ('description', 'description', NULL, FALSE, 140),
  ('remediation', 'remediation', NULL, FALSE, 150),
  ('cweId', 'cweId', NULL, FALSE, 160),
  ('cvssScore', 'cvssScore', NULL, FALSE, 170),
  ('projectAssetId', 'projectAssetId', 'TO_LONG', FALSE, 180),
  ('appSystemId', 'appSystemId', 'TO_LONG', FALSE, 190),
  ('appSubsystemId', 'appSubsystemId', 'TO_LONG', FALSE, 200)
) AS v(source_path, target_field, transform, required_flag, sort_order)
WHERE p.code = 'DT_DEFAULT'
  AND NOT EXISTS (
    SELECT 1 FROM mapping_rule mr
    WHERE mr.profile_id = p.id AND mr.source_path = v.source_path AND mr.target_field = v.target_field
  );

INSERT INTO tool_type (code, name, adapter_code, source_type_id, created_at)
SELECT 'DEPENDENCY_TRACK', 'Dependency-Track', 'dependency-track', st.id, NOW()
FROM source_type st
WHERE st.code = 'SCA'
  AND NOT EXISTS (SELECT 1 FROM tool_type WHERE code = 'DEPENDENCY_TRACK');

INSERT INTO tool_instance (code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config, integration_method, created_at, updated_at)
SELECT 'dtrack-local', 'Dependency-Track 本机', tt.id, 'http://127.0.0.1:8090', cp.id, 'ACTIVE',
       '{"apiKey":""}'::jsonb, 'API_PULL', NOW(), NOW()
FROM tool_type tt, cleansing_profile cp
WHERE tt.code = 'DEPENDENCY_TRACK' AND cp.code = 'DT_DEFAULT'
  AND NOT EXISTS (SELECT 1 FROM tool_instance WHERE code = 'dtrack-local');
