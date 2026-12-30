-- Work orders + approval runtime
CREATE TABLE work_order (
    id                      BIGSERIAL PRIMARY KEY,
    ticket_no               VARCHAR(64)  NOT NULL UNIQUE,
    title                   VARCHAR(512) NOT NULL,
    vulnerability_id        BIGINT NOT NULL REFERENCES vulnerability(id),
    remediation_report_id   BIGINT REFERENCES remediation_report(id),
    workflow_id             BIGINT REFERENCES workflow(id),
    workflow_version_id     BIGINT REFERENCES workflow_version(id),
    current_stage_code      VARCHAR(64)  NOT NULL,
    disposition_status      VARCHAR(32)  NOT NULL,
    assignee_id             BIGINT REFERENCES sys_user(id),
    status                  VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    launch_type             VARCHAR(32)  NOT NULL DEFAULT 'MANUAL',
    pending_approval_id     BIGINT,
    created_by              BIGINT REFERENCES sys_user(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at               TIMESTAMPTZ
);

CREATE INDEX idx_wo_assignee_status ON work_order(assignee_id, status);
CREATE INDEX idx_wo_vuln ON work_order(vulnerability_id);
CREATE INDEX idx_wo_report ON work_order(remediation_report_id);
CREATE UNIQUE INDEX uq_wo_active_vuln ON work_order(vulnerability_id) WHERE status = 'ACTIVE';

CREATE TABLE work_order_approval (
    id                  BIGSERIAL PRIMARY KEY,
    work_order_id       BIGINT NOT NULL REFERENCES work_order(id) ON DELETE CASCADE,
    from_stage          VARCHAR(64) NOT NULL,
    to_stage            VARCHAR(64) NOT NULL,
    transition_type     VARCHAR(32) NOT NULL,
    status              VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    approval_mode       VARCHAR(16) NOT NULL DEFAULT 'ANY',
    remark              TEXT,
    approver_user_ids   JSONB NOT NULL DEFAULT '[]',
    approved_user_ids   JSONB NOT NULL DEFAULT '[]',
    created_by          BIGINT REFERENCES sys_user(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by          BIGINT REFERENCES sys_user(id),
    decided_at          TIMESTAMPTZ,
    decision_remark     TEXT
);

CREATE INDEX idx_wo_approval_wo ON work_order_approval(work_order_id, status);

ALTER TABLE work_order
    ADD CONSTRAINT fk_wo_pending_approval
    FOREIGN KEY (pending_approval_id) REFERENCES work_order_approval(id);

ALTER TABLE remediation_report_item
    ADD COLUMN IF NOT EXISTS work_order_id BIGINT REFERENCES work_order(id);

ALTER TABLE remediation_report
    ADD COLUMN IF NOT EXISTS assignee_id BIGINT REFERENCES sys_user(id);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, t.code
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code IN ('vuln.list', 'vuln.report')) r
CROSS JOIN (VALUES ('vuln.todo'), ('vuln.workorder')) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = t.code
);
