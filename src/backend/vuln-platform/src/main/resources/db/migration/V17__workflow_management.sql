-- Workflow management (config MVP)

CREATE TABLE workflow (
    id                              BIGSERIAL PRIMARY KEY,
    code                            VARCHAR(64) NOT NULL UNIQUE,
    name                            VARCHAR(256) NOT NULL,
    description                     TEXT,
    enabled                         BOOLEAN NOT NULL DEFAULT TRUE,
    is_default                      BOOLEAN NOT NULL DEFAULT FALSE,
    allow_transition_attachment     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX uq_workflow_one_default ON workflow (is_default) WHERE is_default IS TRUE;

CREATE TABLE workflow_version (
    id              BIGSERIAL PRIMARY KEY,
    workflow_id     BIGINT NOT NULL REFERENCES workflow(id) ON DELETE CASCADE,
    version_no      INT NOT NULL,
    status          VARCHAR(32) NOT NULL,
    snapshot_json   TEXT NOT NULL,
    published_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_workflow_version UNIQUE (workflow_id, version_no),
    CONSTRAINT chk_wf_version_status CHECK (status IN ('DRAFT', 'PUBLISHED', 'ARCHIVED'))
);

CREATE INDEX idx_workflow_version_wf ON workflow_version(workflow_id);

CREATE TABLE workflow_binding_rule (
    id                  BIGSERIAL PRIMARY KEY,
    name                VARCHAR(256) NOT NULL,
    tool_type_code      VARCHAR(64),
    org_unit_id         BIGINT REFERENCES org_unit(id),
    workflow_id         BIGINT NOT NULL REFERENCES workflow(id) ON DELETE CASCADE,
    priority            INT NOT NULL DEFAULT 100,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_wf_binding_workflow ON workflow_binding_rule(workflow_id);
CREATE INDEX idx_wf_binding_priority ON workflow_binding_rule(priority);

-- Default standard disposition workflow + published v1
INSERT INTO workflow (id, code, name, description, enabled, is_default, allow_transition_attachment)
VALUES (
    1,
    'STD_DISPOSITION',
    '标准处置流程',
    '平台默认漏洞处置流程：待确认 → 修复中 → 已验证 → 已关闭',
    TRUE,
    TRUE,
    TRUE
);

INSERT INTO workflow_version (id, workflow_id, version_no, status, snapshot_json, published_at)
VALUES (
    1,
    1,
    1,
    'PUBLISHED',
    '{"stages":[{"code":"PENDING","name":"待确认","sortOrder":1,"type":"INITIAL","allowReassign":true},{"code":"FIXING","name":"修复中","sortOrder":2,"type":"IN_PROGRESS","allowReassign":true},{"code":"VERIFIED","name":"已验证","sortOrder":3,"type":"IN_PROGRESS","allowReassign":false},{"code":"CLOSED","name":"已关闭","sortOrder":4,"type":"TERMINAL","allowReassign":false},{"code":"FALSE_POSITIVE","name":"误报","sortOrder":5,"type":"ABNORMAL_TERMINAL","allowReassign":false}],"transitions":[{"from":"PENDING","to":"FIXING","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"NONE"},{"from":"FIXING","to":"VERIFIED","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"OPTIONAL"},{"from":"VERIFIED","to":"CLOSED","type":"FORWARD","trigger":"RESCAN_PASS","condition":"","approvalRequired":false,"remarkRequired":"NONE","attachmentRequired":"NONE"},{"from":"VERIFIED","to":"FIXING","type":"BACKWARD","trigger":"RESCAN_FAIL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"REQUIRED"},{"from":"PENDING","to":"FALSE_POSITIVE","type":"ABNORMAL","trigger":"MANUAL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"OPTIONAL"}]}',
    NOW()
);

-- Draft v2 based on same snapshot for editing demos
INSERT INTO workflow_version (id, workflow_id, version_no, status, snapshot_json)
VALUES (
    2,
    1,
    2,
    'DRAFT',
    '{"stages":[{"code":"PENDING","name":"待确认","sortOrder":1,"type":"INITIAL","allowReassign":true},{"code":"FIXING","name":"修复中","sortOrder":2,"type":"IN_PROGRESS","allowReassign":true},{"code":"VERIFIED","name":"已验证","sortOrder":3,"type":"IN_PROGRESS","allowReassign":false},{"code":"CLOSED","name":"已关闭","sortOrder":4,"type":"TERMINAL","allowReassign":false},{"code":"FALSE_POSITIVE","name":"误报","sortOrder":5,"type":"ABNORMAL_TERMINAL","allowReassign":false}],"transitions":[{"from":"PENDING","to":"FIXING","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"NONE"},{"from":"FIXING","to":"VERIFIED","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"OPTIONAL"},{"from":"VERIFIED","to":"CLOSED","type":"FORWARD","trigger":"RESCAN_PASS","condition":"","approvalRequired":false,"remarkRequired":"NONE","attachmentRequired":"NONE"},{"from":"VERIFIED","to":"FIXING","type":"BACKWARD","trigger":"RESCAN_FAIL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"REQUIRED"},{"from":"PENDING","to":"FALSE_POSITIVE","type":"ABNORMAL","trigger":"MANUAL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"OPTIONAL"}]}'
);

INSERT INTO workflow_binding_rule (id, name, tool_type_code, org_unit_id, workflow_id, priority, enabled)
VALUES
(1, 'SCA 默认', 'SCA', NULL, 1, 20, TRUE),
(2, 'SAST 默认', 'SAST', NULL, 1, 30, TRUE);

SELECT setval('workflow_id_seq', (SELECT MAX(id) FROM workflow));
SELECT setval('workflow_version_id_seq', (SELECT MAX(id) FROM workflow_version));
SELECT setval('workflow_binding_rule_id_seq', (SELECT MAX(id) FROM workflow_binding_rule));

INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code
FROM (VALUES
    ('system.workflows'),
    ('system.workflows.create'),
    ('system.workflows.edit'),
    ('system.workflows.publish'),
    ('system.workflows.rules')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
