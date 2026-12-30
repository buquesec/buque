-- Local mock: 4,000,000 vulnerabilities (idempotent for tool_instance_id = mock-bulk)
-- Run via: scripts/deploy/seed-vuln-4m.ps1

\set ON_ERROR_STOP on

SELECT 'dropping previous mock-bulk...' AS step;
DELETE FROM vulnerability WHERE tool_instance_id = 'mock-bulk';

-- Speed up bulk load: drop secondary indexes, keep PK + unique
DROP INDEX IF EXISTS idx_vuln_disp_sev_updated;
DROP INDEX IF EXISTS idx_vuln_project;
DROP INDEX IF EXISTS idx_vuln_subsystem;
DROP INDEX IF EXISTS idx_vuln_subsys_vendor;
DROP INDEX IF EXISTS idx_vuln_sys_vendor;
DROP INDEX IF EXISTS idx_vuln_org_unit;
DROP INDEX IF EXISTS idx_vulnerability_source_type;
DROP INDEX IF EXISTS idx_vuln_updated_at;

SELECT 'inserting 4,000,000 rows (batched)...' AS step;

DO $$
DECLARE
  batch_size INT := 500000;
  batch_from INT;
  batch_to INT;
BEGIN
  FOR batch_from IN 1..4000000 BY batch_size LOOP
    batch_to := LEAST(batch_from + batch_size - 1, 4000000);
    INSERT INTO vulnerability (
      title, severity_level, disposition_status,
      vendor_vuln_id, fingerprint, vuln_type, location,
      tool_instance_id, external_id,
      project_asset_id, app_system_id, app_subsystem_id,
      org_unit_id, source_type_id,
      discovered_at, created_at, updated_at, closed_at
    )
    SELECT
      (ARRAY['SQL注入','XSS','弱口令','越权','信息泄露','命令注入','SSRF','CSRF'])[1 + ((g - 1) % 8)]
        || '-' || ((g - 1) % 1000) || '-' || g,
      (ARRAY['CRITICAL','HIGH','MEDIUM','LOW'])[1 + ((g - 1) % 4)],
      (ARRAY['PENDING','IN_PROGRESS','FIXED','CLOSED','FALSE_POSITIVE','ACCEPTED'])[1 + ((g - 1) % 6)],
      'MOCK-V-' || g,
      'fp-' || g,
      (ARRAY['注入','跨站','配置','权限','泄露','执行'])[1 + ((g - 1) % 6)],
      '/mod/' || (1 + ((g - 1) % 80)) || '/L' || (10 + ((g - 1) % 900)),
      'mock-bulk',
      'ext-mock-' || g,
      1 + ((g - 1) % 2),
      CASE ((g - 1) % 3) WHEN 0 THEN 1 WHEN 1 THEN 1 ELSE 2 END,
      CASE ((g - 1) % 3) WHEN 0 THEN 1 WHEN 1 THEN 2 ELSE 3 END,
      2 + ((g - 1) % 2),
      1 + ((g - 1) % 5),
      NOW() - (((g % 365)) || ' days')::interval,
      NOW() - (((g % 60)) || ' days')::interval,
      NOW() - (((g % 30)) || ' days')::interval,
      CASE WHEN ((g - 1) % 6) IN (3, 4, 5)
        THEN NOW() - (((g % 10)) || ' days')::interval
        ELSE NULL END
    FROM generate_series(batch_from, batch_to) AS g;
    RAISE NOTICE 'inserted % .. %', batch_from, batch_to;
  END LOOP;
END $$;

SELECT setval(
  pg_get_serial_sequence('vulnerability', 'id'),
  COALESCE((SELECT MAX(id) FROM vulnerability), 1)
);

SELECT 'rebuilding indexes...' AS step;
CREATE INDEX idx_vuln_disp_sev_updated ON vulnerability(disposition_status, severity_level, updated_at DESC);
CREATE INDEX idx_vuln_project ON vulnerability(project_asset_id);
CREATE INDEX idx_vuln_subsystem ON vulnerability(app_subsystem_id);
CREATE INDEX idx_vuln_subsys_vendor ON vulnerability(app_subsystem_id, vendor_vuln_id)
  WHERE vendor_vuln_id IS NOT NULL AND vendor_vuln_id <> '';
CREATE INDEX idx_vuln_sys_vendor ON vulnerability(app_system_id, vendor_vuln_id)
  WHERE vendor_vuln_id IS NOT NULL AND vendor_vuln_id <> '';
CREATE INDEX IF NOT EXISTS idx_vuln_org_unit ON vulnerability(org_unit_id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_source_type ON vulnerability(source_type_id);
CREATE INDEX idx_vuln_updated_at ON vulnerability(updated_at DESC);

ANALYZE vulnerability;

SELECT COUNT(*) AS mock_bulk_count FROM vulnerability WHERE tool_instance_id = 'mock-bulk';
SELECT COUNT(*) AS total_vuln_count FROM vulnerability;
