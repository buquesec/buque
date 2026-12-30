-- 同一条漏洞前置范围：同系统模块 + 同版本；来源幂等不得仅凭外部 ID 跨范围合并
ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS app_subsystem_version_id BIGINT,
    ADD COLUMN IF NOT EXISTS app_subsystem_version VARCHAR(64);

UPDATE vulnerability v
SET app_subsystem_version_id = t.app_subsystem_version_id,
    app_subsystem_version = COALESCE(NULLIF(btrim(t.app_subsystem_version), ''), NULLIF(btrim(t.app_system_version), ''))
FROM scan_task t
WHERE t.id = (
      SELECT sf.scan_task_id
      FROM scan_finding sf
      WHERE sf.vulnerability_id = v.id
      ORDER BY sf.id DESC
      LIMIT 1
  )
  AND (v.app_subsystem_version IS NULL OR v.app_subsystem_version = '');

ALTER TABLE vulnerability DROP CONSTRAINT IF EXISTS uq_vuln_tool_external;
DROP INDEX IF EXISTS uq_vuln_tool_external;

CREATE UNIQUE INDEX IF NOT EXISTS uq_vuln_source_scope
    ON vulnerability (
        tool_instance_id,
        external_id,
        COALESCE(app_subsystem_id, 0),
        COALESCE(lower(btrim(app_subsystem_version)), ''),
        COALESCE(lower(regexp_replace(btrim(source_repo_url), '/+$', '')), ''),
        COALESCE(lower(btrim(source_repo_branch)), '')
    )
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_vuln_scope_version
    ON vulnerability (app_subsystem_id, app_subsystem_version)
    WHERE deleted_at IS NULL;
