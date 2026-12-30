-- Security profile pre-aggregation: snapshot + daily severity + query indexes

CREATE TABLE vuln_profile_snapshot (
    id                  BIGSERIAL PRIMARY KEY,
    scope_type          VARCHAR(32)  NOT NULL,
    scope_id            BIGINT       NOT NULL,
    total_count         BIGINT       NOT NULL DEFAULT 0,
    pending_count       BIGINT       NOT NULL DEFAULT 0,
    critical_count      BIGINT       NOT NULL DEFAULT 0,
    high_count          BIGINT       NOT NULL DEFAULT 0,
    medium_count        BIGINT       NOT NULL DEFAULT 0,
    low_count           BIGINT       NOT NULL DEFAULT 0,
    new_count_30d       BIGINT       NOT NULL DEFAULT 0,
    baseline_count      BIGINT       NOT NULL DEFAULT 0,
    whitelist_count     BIGINT       NOT NULL DEFAULT 0,
    share_json          JSONB        NOT NULL DEFAULT '[]',
    computed_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_vuln_profile_snapshot UNIQUE (scope_type, scope_id)
);

CREATE INDEX idx_profile_snapshot_computed ON vuln_profile_snapshot(computed_at DESC);

ALTER TABLE vuln_stats_daily
    ADD COLUMN IF NOT EXISTS critical_count INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS high_count     INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS medium_count   INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS low_count      INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS updated_at     TIMESTAMPTZ NOT NULL DEFAULT now();

-- Aggregation / pending-list helpers (avoid live multi-COUNT scans)
CREATE INDEX IF NOT EXISTS idx_vuln_app_system ON vulnerability(app_system_id);
CREATE INDEX IF NOT EXISTS idx_vuln_sys_disp ON vulnerability(app_system_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_sys_sev ON vulnerability(app_system_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_proj_disp ON vulnerability(project_asset_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_proj_sev ON vulnerability(project_asset_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_sub_disp ON vulnerability(app_subsystem_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_sub_sev ON vulnerability(app_subsystem_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_created_at ON vulnerability(created_at);
