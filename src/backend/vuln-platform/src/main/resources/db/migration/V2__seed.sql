-- Demo seed data for test environment

INSERT INTO project_asset (id, code, name, category, status) VALUES
(1, 'PJT12342607', 'XM10310001', '甲类', '进行中'),
(2, 'PJT-000001', '跨境转账项目', '甲类', '已关闭');

INSERT INTO app_system (id, code, name, status) VALUES
(1, 'SYS-MOBILE', '手机银行', 'ACTIVE'),
(2, 'SYS-CORE', '核心系统', 'ACTIVE');

INSERT INTO app_subsystem (id, code, name, app_system_id) VALUES
(1, 'SUB-TRANSFER', '转账子系统', 1),
(2, 'SUB-WEALTH', '理财子系统', 1),
(3, 'SUB-ACCT', '账户子系统', 2);

INSERT INTO project_app_system (project_id, app_system_id) VALUES
(1, 1),
(2, 1);

INSERT INTO ingest_skip_rule (id, name, enabled, priority, match_fields, match_mode, scope_type, empty_field_policy, on_match) VALUES
(1, '同子系统第三方编号去重', TRUE, 10, '["vendor_vuln_id"]', 'ALL', 'APP_SUBSYSTEM', 'SKIP_RULE', 'SKIP_INSERT'),
(2, '同应用系统第三方编号去重', FALSE, 20, '["vendor_vuln_id"]', 'ALL', 'APP_SYSTEM', 'SKIP_RULE', 'SKIP_INSERT');

INSERT INTO scan_task (id, name, tool_instance_id, status, started_at, finished_at) VALUES
(1, '手机银行-基线扫描-A', 'fortify-01', 'COMPLETED', NOW() - INTERVAL '14 days', NOW() - INTERVAL '14 days'),
(2, '手机银行-复扫-B', 'fortify-01', 'COMPLETED', NOW() - INTERVAL '7 days', NOW() - INTERVAL '7 days');

INSERT INTO sync_job (id, scan_task_id, status, inserted_count, updated_count, skipped_count, finished_at) VALUES
(1, 1, 'COMPLETED', 3, 0, 0, NOW() - INTERVAL '14 days'),
(2, 2, 'COMPLETED', 1, 1, 1, NOW() - INTERVAL '7 days');

INSERT INTO vulnerability (id, title, severity_level, disposition_status, vendor_vuln_id, fingerprint, tool_instance_id, external_id, app_system_id, app_subsystem_id, project_asset_id, discovered_at) VALUES
(1, 'SQL注入-转账接口', 'HIGH', 'PENDING', 'FV-10001', 'fp-transfer-sql', 'fortify-01', 'ext-10001', 1, 1, 1, NOW() - INTERVAL '20 days'),
(2, 'XSS-理财页面', 'MEDIUM', 'PENDING', 'FV-10002', 'fp-wealth-xss', 'fortify-01', 'ext-10002', 1, 2, 1, NOW() - INTERVAL '20 days'),
(3, '弱口令-管理后台', 'HIGH', 'CLOSED', 'FV-10003', 'fp-admin-weak', 'fortify-01', 'ext-10003', 1, 1, 1, NOW() - INTERVAL '30 days');

UPDATE vulnerability SET closed_at = NOW() - INTERVAL '10 days' WHERE id = 3;

INSERT INTO scan_finding (scan_task_id, sync_job_id, match_key, vendor_vuln_id, app_system_id, app_subsystem_id, ingest_result, vulnerability_id, raw_finding_id, title, severity_level) VALUES
(1, 1, 'SUB1:FV-10001', 'FV-10001', 1, 1, 'INSERTED', 1, 'raw-a-1', 'SQL注入-转账接口', 'HIGH'),
(1, 1, 'SUB1:FV-10003', 'FV-10003', 1, 1, 'INSERTED', 3, 'raw-a-2', '弱口令-管理后台', 'HIGH'),
(1, 1, 'SUB2:FV-10002', 'FV-10002', 1, 2, 'INSERTED', 2, 'raw-a-3', 'XSS-理财页面', 'MEDIUM'),
(2, 2, 'SUB1:FV-10001', 'FV-10001', 1, 1, 'UPDATED', 1, 'raw-b-1', 'SQL注入-转账接口', 'HIGH'),
(2, 2, 'SUB1:FV-10001-DUP', 'FV-10001', 1, 1, 'SKIPPED_EXISTING', 1, 'raw-b-2', 'SQL注入-转账接口(重复)', 'HIGH'),
(2, 2, 'SUB2:FV-10004', 'FV-10004', 1, 2, 'INSERTED', NULL, 'raw-b-3', 'CSRF-理财提交', 'MEDIUM');

INSERT INTO vulnerability (id, title, severity_level, disposition_status, vendor_vuln_id, fingerprint, tool_instance_id, external_id, app_system_id, app_subsystem_id, project_asset_id, discovered_at) VALUES
(4, 'CSRF-理财提交', 'MEDIUM', 'PENDING', 'FV-10004', 'fp-wealth-csrf', 'fortify-01', 'ext-10004', 1, 2, 1, NOW() - INTERVAL '7 days');

UPDATE scan_finding SET vulnerability_id = 4 WHERE raw_finding_id = 'raw-b-3';
UPDATE sync_job SET inserted_count = 1, updated_count = 1, skipped_count = 1 WHERE id = 2;

-- Daily stats for security profile trends (last 30 days sample)
INSERT INTO vuln_stats_daily (scope_type, scope_id, stat_date, new_count, total_count, pending_count, baseline_count)
SELECT 'APP_SYSTEM', 1, (CURRENT_DATE - offs), GREATEST(0, 2 + (offs % 5) - 2), 60 + offs, 25 + (offs % 3), 15 + (offs % 2)
FROM generate_series(0, 29) AS offs;

SELECT setval('project_asset_id_seq', (SELECT MAX(id) FROM project_asset));
SELECT setval('app_system_id_seq', (SELECT MAX(id) FROM app_system));
SELECT setval('app_subsystem_id_seq', (SELECT MAX(id) FROM app_subsystem));
SELECT setval('scan_task_id_seq', (SELECT MAX(id) FROM scan_task));
SELECT setval('sync_job_id_seq', (SELECT MAX(id) FROM sync_job));
SELECT setval('vulnerability_id_seq', (SELECT MAX(id) FROM vulnerability));
SELECT setval('ingest_skip_rule_id_seq', (SELECT MAX(id) FROM ingest_skip_rule));
