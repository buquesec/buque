-- 临时效率数据：5000 项目、5000 应用系统、5000 系统模块、500 万漏洞。
-- 标记 tool_instance_id = LOADTEST，编号 VUL-LT-。不删除已有漏洞。
-- 清掉：DELETE FROM vulnerability WHERE tool_instance_id = 'LOADTEST';
--       再按 LOAD-P- / LOAD-S- / LOAD-M- 删项目、应用系统、系统模块和挂接。

\set ON_ERROR_STOP on
\timing on
SET client_min_messages = notice;
SET synchronous_commit = off;

INSERT INTO project_asset (code, name, status)
SELECT 'LOAD-P-' || lpad(i::text, 5, '0'), '效率测试项目 ' || i, '进行中'
FROM generate_series(1, 5000) i
WHERE NOT EXISTS (
  SELECT 1 FROM project_asset p WHERE p.code = 'LOAD-P-' || lpad(i::text, 5, '0')
);

INSERT INTO app_system (code, name, status)
SELECT 'LOAD-S-' || lpad(i::text, 5, '0'), '效率测试系统 ' || i, '活跃'
FROM generate_series(1, 5000) i
WHERE NOT EXISTS (
  SELECT 1 FROM app_system s WHERE s.code = 'LOAD-S-' || lpad(i::text, 5, '0')
);

INSERT INTO app_subsystem (code, name, app_system_id, status)
SELECT 'LOAD-M-' || lpad(i::text, 5, '0'), '效率测试模块 ' || i, s.id, '活跃'
FROM generate_series(1, 5000) i
JOIN app_system s ON s.code = 'LOAD-S-' || lpad(i::text, 5, '0')
WHERE NOT EXISTS (
  SELECT 1 FROM app_subsystem m WHERE m.code = 'LOAD-M-' || lpad(i::text, 5, '0')
);

INSERT INTO project_app_system (project_id, app_system_id)
SELECT p.id, s.id
FROM generate_series(1, 5000) i
JOIN project_asset p ON p.code = 'LOAD-P-' || lpad(i::text, 5, '0')
JOIN app_system s ON s.code = 'LOAD-S-' || lpad(i::text, 5, '0')
WHERE NOT EXISTS (
  SELECT 1 FROM project_app_system x WHERE x.project_id = p.id AND x.app_system_id = s.id
);

DROP TABLE IF EXISTS loadtest_slot;
CREATE UNLOGGED TABLE loadtest_slot (
  n int PRIMARY KEY,
  project_id bigint NOT NULL,
  system_id bigint NOT NULL,
  subsystem_id bigint NOT NULL
);
INSERT INTO loadtest_slot (n, project_id, system_id, subsystem_id)
SELECT i - 1, p.id, s.id, m.id
FROM generate_series(1, 5000) i
JOIN project_asset p ON p.code = 'LOAD-P-' || lpad(i::text, 5, '0')
JOIN app_system s ON s.code = 'LOAD-S-' || lpad(i::text, 5, '0')
JOIN app_subsystem m ON m.code = 'LOAD-M-' || lpad(i::text, 5, '0');
ANALYZE loadtest_slot;

-- 二级索引先拿掉，插完再按原定义建回。主键和漏洞编号唯一索引保留。
DROP INDEX IF EXISTS idx_vuln_app_system;
DROP INDEX IF EXISTS idx_vuln_component_name;
DROP INDEX IF EXISTS idx_vuln_created_at;
DROP INDEX IF EXISTS idx_vuln_deleted_at;
DROP INDEX IF EXISTS idx_vuln_open_updated;
DROP INDEX IF EXISTS idx_vuln_disp_sev_updated;
DROP INDEX IF EXISTS idx_vuln_org_unit;
DROP INDEX IF EXISTS idx_vuln_pending_track;
DROP INDEX IF EXISTS idx_vuln_proj_disp;
DROP INDEX IF EXISTS idx_vuln_proj_sev;
DROP INDEX IF EXISTS idx_vuln_project;
DROP INDEX IF EXISTS idx_vuln_regulatory;
DROP INDEX IF EXISTS idx_vuln_repo_branch;
DROP INDEX IF EXISTS idx_vuln_scope_version;
DROP INDEX IF EXISTS idx_vuln_sla_due;
DROP INDEX IF EXISTS idx_vuln_sub_disp;
DROP INDEX IF EXISTS idx_vuln_sub_sev;
DROP INDEX IF EXISTS idx_vuln_subsys_vendor;
DROP INDEX IF EXISTS idx_vuln_subsystem;
DROP INDEX IF EXISTS idx_vuln_sys_disp;
DROP INDEX IF EXISTS idx_vuln_sys_sev;
DROP INDEX IF EXISTS idx_vuln_sys_vendor;
DROP INDEX IF EXISTS idx_vulnerability_source_type;

ALTER TABLE vulnerability DISABLE TRIGGER trg_vulnerability_vuln_no;

CREATE OR REPLACE PROCEDURE loadtest_fill()
LANGUAGE plpgsql
AS $$
DECLARE
  b int;
  lo bigint;
  hi bigint;
  done bigint;
  t0 timestamptz;
BEGIN
  PERFORM set_config('synchronous_commit', 'off', false);
  PERFORM set_config('statement_timeout', '0', false);
  done := COALESCE((
    SELECT max(external_id::bigint)
    FROM vulnerability
    WHERE tool_instance_id = 'LOADTEST' AND external_id ~ '^[0-9]+$'
  ), 0);
  FOR b IN 0..9 LOOP
    lo := b * 500000 + 1;
    hi := (b + 1) * 500000;
    IF hi <= done THEN
      CONTINUE;
    END IF;
    IF lo <= done THEN
      lo := done + 1;
    END IF;
    t0 := clock_timestamp();
    INSERT INTO vulnerability (
      vuln_no, title, severity_level, disposition_status,
      vendor_vuln_id, vuln_type, location,
      tool_instance_id, external_id,
      project_asset_id, app_system_id, app_subsystem_id,
      vpt_level, cwe_id,
      discovered_at, created_at, updated_at, sla_due_at, closed_at
    )
    SELECT
      'VUL-LT-' || lpad(g::text, 7, '0'),
      (ARRAY['SQL注入','跨站脚本','硬编码密钥','过期组件','路径穿越','越权','弱口令','信息泄露'])[1 + ((g - 1) % 8)]
        || '-' || ((g - 1) % 5000 + 1) || '-' || g,
      CASE
        WHEN g % 20 = 0 THEN 'CRITICAL'
        WHEN g % 20 < 4 THEN 'HIGH'
        WHEN g % 20 < 12 THEN 'MEDIUM'
        ELSE 'LOW'
      END,
      CASE
        WHEN g % 20 < 8 THEN 'PENDING'
        WHEN g % 20 < 13 THEN 'IN_PROGRESS'
        WHEN g % 20 < 16 THEN 'FIXED'
        WHEN g % 20 < 19 THEN 'CLOSED'
        ELSE 'FALSE_POSITIVE'
      END,
      'LT-' || g,
      (ARRAY['注入','跨站脚本','配置缺陷','权限控制','信息泄露','代码执行'])[1 + ((g - 1) % 6)],
      '/mod/' || ((g - 1) % 5000 + 1) || '/L' || (10 + ((g - 1) % 900)),
      'LOADTEST',
      g::text,
      sl.project_id,
      sl.system_id,
      sl.subsystem_id,
      (ARRAY['P0','P1','P2','P3'])[1 + ((g - 1) % 4)],
      'CWE-' || (20 + ((g - 1) % 80)),
      now() - ((g % 90) || ' days')::interval,
      now() - ((g % 90) || ' days')::interval,
      now() - ((g % 30) || ' days')::interval,
      CURRENT_DATE + (((g % 60) - 20) || ' days')::interval,
      CASE WHEN g % 20 >= 16 THEN now() - ((g % 10) || ' days')::interval ELSE NULL END
    FROM generate_series(lo, hi) g
    JOIN loadtest_slot sl ON sl.n = ((g - 1) % 5000);
    COMMIT;
    RAISE NOTICE 'inserted % .. % in %', lo, hi, clock_timestamp() - t0;
  END LOOP;
END;
$$;

CALL loadtest_fill();
