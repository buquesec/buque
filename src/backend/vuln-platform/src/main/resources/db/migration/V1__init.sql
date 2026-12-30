-- Core schema aligned with overall-design v2.2 (test environment subset)

CREATE TABLE project_asset (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(256) NOT NULL,
    category        VARCHAR(32),
    status          VARCHAR(32),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE app_system (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(256) NOT NULL,
    status          VARCHAR(32),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE app_subsystem (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(256) NOT NULL,
    app_system_id   BIGINT NOT NULL REFERENCES app_system(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_app_subsystem_system ON app_subsystem(app_system_id);

CREATE TABLE project_app_system (
    project_id      BIGINT NOT NULL REFERENCES project_asset(id),
    app_system_id   BIGINT NOT NULL REFERENCES app_system(id),
    PRIMARY KEY (project_id, app_system_id)
);

CREATE TABLE scan_task (
    id              BIGSERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL,
    tool_instance_id VARCHAR(64),
    status          VARCHAR(32) NOT NULL DEFAULT 'COMPLETED',
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE sync_job (
    id              BIGSERIAL PRIMARY KEY,
    scan_task_id    BIGINT NOT NULL REFERENCES scan_task(id),
    status          VARCHAR(32) NOT NULL DEFAULT 'RUNNING',
    inserted_count  INT NOT NULL DEFAULT 0,
    updated_count   INT NOT NULL DEFAULT 0,
    skipped_count   INT NOT NULL DEFAULT 0,
    rejected_count  INT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);

CREATE TABLE vulnerability (
    id                  BIGSERIAL PRIMARY KEY,
    title               VARCHAR(512) NOT NULL,
    severity_level      VARCHAR(16) NOT NULL,
    disposition_status  VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    cve_id              VARCHAR(64),
    vendor_vuln_id      VARCHAR(128),
    fingerprint         VARCHAR(256),
    vuln_type           VARCHAR(128),
    location            VARCHAR(512),
    tool_instance_id    VARCHAR(64),
    external_id         VARCHAR(128),
    project_asset_id    BIGINT REFERENCES project_asset(id),
    app_system_id       BIGINT REFERENCES app_system(id),
    app_subsystem_id    BIGINT REFERENCES app_subsystem(id),
    custom_fields       JSONB,
    discovered_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at           TIMESTAMPTZ,
    CONSTRAINT uq_vuln_tool_external UNIQUE (tool_instance_id, external_id)
);

CREATE INDEX idx_vuln_disp_sev_updated ON vulnerability(disposition_status, severity_level, updated_at DESC);
CREATE INDEX idx_vuln_project ON vulnerability(project_asset_id);
CREATE INDEX idx_vuln_subsystem ON vulnerability(app_subsystem_id);
CREATE INDEX idx_vuln_subsys_vendor ON vulnerability(app_subsystem_id, vendor_vuln_id)
    WHERE vendor_vuln_id IS NOT NULL AND vendor_vuln_id <> '';
CREATE INDEX idx_vuln_sys_vendor ON vulnerability(app_system_id, vendor_vuln_id)
    WHERE vendor_vuln_id IS NOT NULL AND vendor_vuln_id <> '';

CREATE TABLE ingest_skip_rule (
    id                  BIGSERIAL PRIMARY KEY,
    name                VARCHAR(128) NOT NULL,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    priority            INT NOT NULL DEFAULT 100,
    match_fields        JSONB NOT NULL,
    match_mode          VARCHAR(8) NOT NULL DEFAULT 'ALL',
    scope_type          VARCHAR(32) NOT NULL DEFAULT 'APP_SUBSYSTEM',
    empty_field_policy  VARCHAR(32) NOT NULL DEFAULT 'SKIP_RULE',
    on_match            VARCHAR(32) NOT NULL DEFAULT 'SKIP_INSERT',
    apply_to            JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ingest_skip_log (
    id                  BIGSERIAL PRIMARY KEY,
    sync_job_id         BIGINT NOT NULL REFERENCES sync_job(id),
    rule_id             BIGINT REFERENCES ingest_skip_rule(id),
    rule_name           VARCHAR(128),
    match_snapshot      JSONB,
    existing_vuln_id    BIGINT REFERENCES vulnerability(id),
    reason              VARCHAR(128) NOT NULL,
    raw_finding_id      VARCHAR(128),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_ingest_skip_log_job ON ingest_skip_log(sync_job_id);

CREATE TABLE scan_finding (
    id                  BIGSERIAL PRIMARY KEY,
    scan_task_id        BIGINT NOT NULL REFERENCES scan_task(id),
    sync_job_id         BIGINT REFERENCES sync_job(id),
    match_key           VARCHAR(128) NOT NULL,
    vendor_vuln_id      VARCHAR(128),
    cve_id              VARCHAR(64),
    fingerprint         VARCHAR(256),
    app_system_id       BIGINT REFERENCES app_system(id),
    app_subsystem_id    BIGINT REFERENCES app_subsystem(id),
    ingest_result       VARCHAR(32) NOT NULL,
    vulnerability_id    BIGINT REFERENCES vulnerability(id),
    raw_finding_id      VARCHAR(128),
    title               VARCHAR(512),
    severity_level      VARCHAR(16),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_scan_finding_task ON scan_finding(scan_task_id);
CREATE INDEX idx_scan_finding_task_key ON scan_finding(scan_task_id, match_key);

CREATE TABLE vuln_stats_daily (
    id              BIGSERIAL PRIMARY KEY,
    scope_type      VARCHAR(32) NOT NULL,
    scope_id        BIGINT NOT NULL,
    stat_date       DATE NOT NULL,
    new_count       INT NOT NULL DEFAULT 0,
    total_count     INT NOT NULL DEFAULT 0,
    pending_count   INT NOT NULL DEFAULT 0,
    baseline_count  INT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_vuln_stats_daily UNIQUE (scope_type, scope_id, stat_date)
);
