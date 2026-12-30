-- 态势和列表总数按 cron 预计算。打开页面只读这里，不再对漏洞大表现算。
ALTER TABLE system_config
    ADD COLUMN IF NOT EXISTS posture_snapshot_cron VARCHAR(64) NOT NULL DEFAULT '0 8/15 * * * *';
ALTER TABLE system_config
    ADD COLUMN IF NOT EXISTS vuln_list_count_cron VARCHAR(64) NOT NULL DEFAULT '0 1/5 * * * *';

CREATE TABLE IF NOT EXISTS vuln_posture_snapshot (
    id           BIGSERIAL PRIMARY KEY,
    scope_key    VARCHAR(80)  NOT NULL,
    range_code   VARCHAR(8)   NOT NULL,
    project_id   BIGINT       NOT NULL DEFAULT 0,
    payload      TEXT         NOT NULL,
    computed_at  TIMESTAMPTZ  NOT NULL,
    plan_cron    VARCHAR(64)  NOT NULL,
    CONSTRAINT uq_vuln_posture_snapshot UNIQUE (scope_key, range_code, project_id)
);

CREATE TABLE IF NOT EXISTS vuln_list_count (
    scope_key    VARCHAR(80) PRIMARY KEY,
    total_count  BIGINT       NOT NULL,
    computed_at  TIMESTAMPTZ  NOT NULL,
    plan_cron    VARCHAR(64)  NOT NULL,
    scope_json   TEXT
);

-- 范围用户或指定项目打开后登记，下一轮任务补算。全局不登记。
CREATE TABLE IF NOT EXISTS stats_refresh_request (
    scope_key    VARCHAR(80) NOT NULL,
    project_id   BIGINT      NOT NULL DEFAULT 0,
    scope_json   TEXT,
    requested_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (scope_key, project_id)
);

CREATE TABLE IF NOT EXISTS stats_refresh_state (
    plan_code         VARCHAR(32) PRIMARY KEY,
    last_success_at   TIMESTAMPTZ,
    last_success_cron VARCHAR(64),
    last_skip_at      TIMESTAMPTZ,
    last_error_at     TIMESTAMPTZ,
    last_error        TEXT
);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, 'system.vuln-config.statsRefresh'
FROM role r
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = 'system.vuln-config.statsRefresh'
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'system.vuln-config.statsRefresh'
FROM role_menu rm
WHERE rm.menu_code = 'system.vuln-config.dedupRule'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'system.vuln-config.statsRefresh'
  );
