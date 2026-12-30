-- Remediation report (batch launch)
CREATE TABLE remediation_report (
    id                  BIGSERIAL PRIMARY KEY,
    report_no           VARCHAR(64)  NOT NULL UNIQUE,
    title               VARCHAR(512) NOT NULL,
    app_system_id       BIGINT REFERENCES app_system(id),
    app_subsystem_id    BIGINT NOT NULL REFERENCES app_subsystem(id),
    status              VARCHAR(32)  NOT NULL DEFAULT 'OPEN',
    launch_mode         VARCHAR(32)  NOT NULL,
    filter_snapshot     JSONB,
    workflow_id         BIGINT,
    workflow_version_id BIGINT,
    total_count         INT NOT NULL DEFAULT 0,
    success_count       INT NOT NULL DEFAULT 0,
    skipped_count       INT NOT NULL DEFAULT 0,
    remark              TEXT,
    created_by          BIGINT REFERENCES sys_user(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at           TIMESTAMPTZ
);

CREATE INDEX idx_rem_report_subsystem ON remediation_report(app_subsystem_id);
CREATE INDEX idx_rem_report_created ON remediation_report(created_at DESC);

CREATE TABLE remediation_report_item (
    id           BIGSERIAL PRIMARY KEY,
    report_id    BIGINT NOT NULL REFERENCES remediation_report(id) ON DELETE CASCADE,
    vuln_id      BIGINT NOT NULL REFERENCES vulnerability(id),
    item_status  VARCHAR(32) NOT NULL,
    skip_reason  VARCHAR(512),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (report_id, vuln_id)
);

CREATE INDEX idx_rem_report_item_vuln ON remediation_report_item(vuln_id);
CREATE INDEX idx_rem_report_item_report ON remediation_report_item(report_id);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, t.code
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list') r
CROSS JOIN (VALUES ('vuln.list.launch'), ('vuln.report')) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = t.code
);
