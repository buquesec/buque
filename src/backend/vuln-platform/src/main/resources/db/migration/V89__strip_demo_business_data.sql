-- Remove unused Flyway demo rows. Skip anything still referenced (local/dev data).

CREATE TEMP TABLE seed_org ON COMMIT DROP AS
SELECT id FROM org_unit
WHERE (id, code, name) IN (
    (1, 'ROOT', '总行'),
    (2, 'SEC', '信息安全部'),
    (3, 'DEV', '研发中心')
);

CREATE TEMP TABLE seed_project ON COMMIT DROP AS
SELECT id FROM project_asset
WHERE (code, name) IN (
    ('PJT12342607', 'XM10310001'),
    ('PJT-000001', '跨境转账项目')
);

CREATE TEMP TABLE seed_app ON COMMIT DROP AS
SELECT id FROM app_system
WHERE (code, name) IN (
    ('SYS-MOBILE', '手机银行'),
    ('SYS-CORE', '核心系统')
);

CREATE TEMP TABLE seed_sub ON COMMIT DROP AS
SELECT id FROM app_subsystem
WHERE (code, name) IN (
    ('SUB-TRANSFER', '转账子系统'),
    ('SUB-WEALTH', '理财子系统'),
    ('SUB-ACCT', '账户子系统')
);

CREATE TEMP TABLE seed_vuln ON COMMIT DROP AS
SELECT id FROM vulnerability
WHERE fingerprint IN ('fp-transfer-sql', 'fp-wealth-xss', 'fp-admin-weak', 'fp-wealth-csrf');

CREATE TEMP TABLE seed_task ON COMMIT DROP AS
SELECT id FROM scan_task
WHERE name IN ('手机银行-基线扫描-A', '手机银行-复扫-B');

CREATE TEMP TABLE seed_wo ON COMMIT DROP AS
SELECT id FROM work_order
WHERE vulnerability_id IN (SELECT id FROM seed_vuln);

UPDATE work_order SET pending_approval_id = NULL
WHERE id IN (SELECT id FROM seed_wo);

DELETE FROM work_order_attachment WHERE work_order_id IN (SELECT id FROM seed_wo);
DELETE FROM work_order_handler_log WHERE work_order_id IN (SELECT id FROM seed_wo);
DELETE FROM work_order_item WHERE work_order_id IN (SELECT id FROM seed_wo)
    OR vulnerability_id IN (SELECT id FROM seed_vuln);
DELETE FROM work_order_approval WHERE work_order_id IN (SELECT id FROM seed_wo);
DELETE FROM export_report WHERE report_type = 'WORK_ORDER' AND source_id IN (SELECT id FROM seed_wo);

UPDATE remediation_report SET work_order_id = NULL
WHERE work_order_id IN (SELECT id FROM seed_wo);
DELETE FROM remediation_report_item
WHERE vuln_id IN (SELECT id FROM seed_vuln)
   OR work_order_id IN (SELECT id FROM seed_wo);

DELETE FROM work_order WHERE id IN (SELECT id FROM seed_wo);

DELETE FROM regulatory_vuln_hit WHERE vulnerability_id IN (SELECT id FROM seed_vuln);
DELETE FROM regulatory_vuln
WHERE reg_no IN (
    'REG-2021-LOG4J', 'REG-2021-XSS', 'REG-2024-WEAK', 'REG-2024-CSRF', 'REG-2025-SPRING'
)
AND NOT EXISTS (
    SELECT 1 FROM regulatory_vuln_hit h WHERE h.regulatory_id = regulatory_vuln.id
);

DELETE FROM vuln_baseline_item WHERE vulnerability_id IN (SELECT id FROM seed_vuln);
DELETE FROM vuln_baseline b
WHERE (
    source_scan_task_id IN (SELECT id FROM seed_task)
    OR (scope_type = 'APP_SYSTEM' AND scope_id IN (SELECT id FROM seed_app))
    OR (scope_type = 'APP_SUBSYSTEM' AND scope_id IN (SELECT id FROM seed_sub))
    OR (scope_type = 'PROJECT' AND scope_id IN (SELECT id FROM seed_project))
)
AND NOT EXISTS (
    SELECT 1 FROM vuln_baseline_item i WHERE i.baseline_id = b.id
);

DELETE FROM vuln_whitelist_attachment
WHERE whitelist_rule_id IN (
    SELECT id FROM vuln_whitelist_rule
    WHERE match_vulnerability_id IN (SELECT id FROM seed_vuln)
);
DELETE FROM vuln_whitelist_rule
WHERE match_vulnerability_id IN (SELECT id FROM seed_vuln);

DELETE FROM vuln_disposition_history WHERE vuln_id IN (SELECT id FROM seed_vuln);

DELETE FROM ingest_skip_log
WHERE existing_vuln_id IN (SELECT id FROM seed_vuln)
   OR sync_job_id IN (SELECT id FROM sync_job WHERE scan_task_id IN (SELECT id FROM seed_task));
DELETE FROM scan_finding
WHERE vulnerability_id IN (SELECT id FROM seed_vuln)
   OR scan_task_id IN (SELECT id FROM seed_task);
DELETE FROM raw_finding
WHERE scan_task_id IN (SELECT id FROM seed_task)
   OR sync_job_id IN (SELECT id FROM sync_job WHERE scan_task_id IN (SELECT id FROM seed_task));

DELETE FROM vulnerability WHERE id IN (SELECT id FROM seed_vuln);

DELETE FROM task_gate_trigger_log WHERE scan_task_id IN (SELECT id FROM seed_task);
DELETE FROM sync_job WHERE scan_task_id IN (SELECT id FROM seed_task);
DELETE FROM scan_task WHERE id IN (SELECT id FROM seed_task);

DELETE FROM remediation_report r
WHERE (
    r.app_system_id IN (SELECT id FROM seed_app)
    OR r.app_subsystem_id IN (SELECT id FROM seed_sub)
)
AND NOT EXISTS (
    SELECT 1 FROM remediation_report_item i WHERE i.report_id = r.id
)
AND NOT EXISTS (
    SELECT 1 FROM work_order w WHERE w.remediation_report_id = r.id
);

DELETE FROM app_subsystem_version v
WHERE v.app_subsystem_id IN (SELECT id FROM seed_sub)
  AND NOT EXISTS (
      SELECT 1 FROM vulnerability x WHERE x.app_subsystem_id = v.app_subsystem_id
  );
DELETE FROM app_system_version v
WHERE v.app_system_id IN (SELECT id FROM seed_app)
  AND NOT EXISTS (
      SELECT 1 FROM vulnerability x WHERE x.app_system_id = v.app_system_id
  );

DELETE FROM project_app_system x
WHERE x.project_id IN (SELECT id FROM seed_project)
  AND x.app_system_id IN (SELECT id FROM seed_app)
  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.project_asset_id = x.project_id)
  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_system_id = x.app_system_id);

DELETE FROM app_subsystem s
WHERE s.id IN (SELECT id FROM seed_sub)
  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_subsystem_id = s.id)
  AND NOT EXISTS (SELECT 1 FROM scan_finding f WHERE f.app_subsystem_id = s.id)
  AND NOT EXISTS (SELECT 1 FROM remediation_report r WHERE r.app_subsystem_id = s.id);

DELETE FROM app_system a
WHERE a.id IN (SELECT id FROM seed_app)
  AND NOT EXISTS (SELECT 1 FROM app_subsystem s WHERE s.app_system_id = a.id)
  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_system_id = a.id)
  AND NOT EXISTS (SELECT 1 FROM scan_finding f WHERE f.app_system_id = a.id)
  AND NOT EXISTS (SELECT 1 FROM remediation_report r WHERE r.app_system_id = a.id);

DELETE FROM project_asset p
WHERE p.id IN (SELECT id FROM seed_project)
  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.project_asset_id = p.id)
  AND NOT EXISTS (SELECT 1 FROM project_app_system x WHERE x.project_id = p.id);

DELETE FROM vuln_stats_daily d
WHERE (
    (d.scope_type = 'APP_SYSTEM' AND d.scope_id IN (SELECT id FROM seed_app)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_system_id = d.scope_id))
    OR (d.scope_type = 'APP_SUBSYSTEM' AND d.scope_id IN (SELECT id FROM seed_sub)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_subsystem_id = d.scope_id))
    OR (d.scope_type = 'PROJECT' AND d.scope_id IN (SELECT id FROM seed_project)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.project_asset_id = d.scope_id))
);
DELETE FROM vuln_profile_snapshot s
WHERE (
    (s.scope_type = 'APP_SYSTEM' AND s.scope_id IN (SELECT id FROM seed_app)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_system_id = s.scope_id))
    OR (s.scope_type = 'APP_SUBSYSTEM' AND s.scope_id IN (SELECT id FROM seed_sub)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_subsystem_id = s.scope_id))
    OR (s.scope_type = 'PROJECT' AND s.scope_id IN (SELECT id FROM seed_project)
        AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.project_asset_id = s.scope_id))
);

UPDATE role_data_scope
SET scope_type = 'ALL', scope_id = NULL
WHERE role_id IN (2, 3)
  AND (
      (scope_type = 'APP_SYSTEM' AND scope_id IN (SELECT id FROM seed_app)
          AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_system_id = role_data_scope.scope_id))
      OR (scope_type = 'APP_SUBSYSTEM' AND scope_id IN (SELECT id FROM seed_sub)
          AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.app_subsystem_id = role_data_scope.scope_id))
      OR (scope_type = 'PROJECT' AND scope_id IN (SELECT id FROM seed_project)
          AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.project_asset_id = role_data_scope.scope_id))
  );

UPDATE sys_user SET org_unit_id = NULL
WHERE org_unit_id IN (
    SELECT o.id FROM org_unit o
    WHERE o.id IN (SELECT id FROM seed_org)
      AND NOT EXISTS (
          SELECT 1 FROM org_unit c
          WHERE c.parent_id = o.id AND c.id NOT IN (SELECT id FROM seed_org)
      )
);

UPDATE workflow_binding_rule SET org_unit_id = NULL
WHERE org_unit_id IN (
    SELECT o.id FROM org_unit o
    WHERE o.id IN (SELECT id FROM seed_org)
      AND NOT EXISTS (
          SELECT 1 FROM org_unit c
          WHERE c.parent_id = o.id AND c.id NOT IN (SELECT id FROM seed_org)
      )
);

DELETE FROM org_unit o
WHERE o.id IN (SELECT id FROM seed_org)
  AND parent_id IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM org_unit child
      WHERE child.parent_id = o.id
        AND child.id NOT IN (SELECT id FROM seed_org)
  )
  AND NOT EXISTS (SELECT 1 FROM sys_user u WHERE u.org_unit_id = o.id)
  AND NOT EXISTS (SELECT 1 FROM project_asset p WHERE p.owner_dept_id = o.id)
  AND NOT EXISTS (SELECT 1 FROM app_system a WHERE a.dept_id = o.id OR a.biz_dept_id = o.id OR a.dev_dept_id = o.id);

DELETE FROM org_unit o
WHERE o.id IN (SELECT id FROM seed_org)
  AND parent_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM org_unit c WHERE c.parent_id = o.id)
  AND NOT EXISTS (SELECT 1 FROM sys_user u WHERE u.org_unit_id = o.id);

SELECT setval('org_unit_id_seq', COALESCE((SELECT MAX(id) FROM org_unit), 1), EXISTS (SELECT 1 FROM org_unit));
SELECT setval('project_asset_id_seq', COALESCE((SELECT MAX(id) FROM project_asset), 1), EXISTS (SELECT 1 FROM project_asset));
SELECT setval('app_system_id_seq', COALESCE((SELECT MAX(id) FROM app_system), 1), EXISTS (SELECT 1 FROM app_system));
SELECT setval('app_subsystem_id_seq', COALESCE((SELECT MAX(id) FROM app_subsystem), 1), EXISTS (SELECT 1 FROM app_subsystem));
SELECT setval('vulnerability_id_seq', COALESCE((SELECT MAX(id) FROM vulnerability), 1), EXISTS (SELECT 1 FROM vulnerability));
SELECT setval('scan_task_id_seq', COALESCE((SELECT MAX(id) FROM scan_task), 1), EXISTS (SELECT 1 FROM scan_task));
SELECT setval('sync_job_id_seq', COALESCE((SELECT MAX(id) FROM sync_job), 1), EXISTS (SELECT 1 FROM sync_job));
SELECT setval('work_order_id_seq', COALESCE((SELECT MAX(id) FROM work_order), 1), EXISTS (SELECT 1 FROM work_order));
SELECT setval('regulatory_vuln_id_seq', COALESCE((SELECT MAX(id) FROM regulatory_vuln), 1), EXISTS (SELECT 1 FROM regulatory_vuln));
