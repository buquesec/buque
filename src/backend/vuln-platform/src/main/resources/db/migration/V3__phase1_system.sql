-- Phase 1: org / RBAC / tool instance / cleansing / raw findings

CREATE TABLE org_unit (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(256) NOT NULL,
    parent_id       BIGINT REFERENCES org_unit(id),
    external_id     VARCHAR(128),
    sort_order      INT NOT NULL DEFAULT 0,
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    source          VARCHAR(16) NOT NULL DEFAULT 'MANUAL',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_org_unit_parent ON org_unit(parent_id);

CREATE TABLE sys_user (
    id              BIGSERIAL PRIMARY KEY,
    username        VARCHAR(64) NOT NULL UNIQUE,
    display_name    VARCHAR(128) NOT NULL,
    email           VARCHAR(256),
    org_unit_id     BIGINT REFERENCES org_unit(id),
    external_id     VARCHAR(128),
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    source          VARCHAR(16) NOT NULL DEFAULT 'MANUAL',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sys_user_org ON sys_user(org_unit_id);

CREATE TABLE role (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(128) NOT NULL,
    description     VARCHAR(512),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE user_role (
    user_id         BIGINT NOT NULL REFERENCES sys_user(id) ON DELETE CASCADE,
    role_id         BIGINT NOT NULL REFERENCES role(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- Data scope: ALL | PROJECT | APP_SYSTEM | APP_SUBSYSTEM (AND across dimensions when multiple)
CREATE TABLE role_data_scope (
    id              BIGSERIAL PRIMARY KEY,
    role_id         BIGINT NOT NULL REFERENCES role(id) ON DELETE CASCADE,
    scope_type      VARCHAR(32) NOT NULL,
    scope_id        BIGINT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_role_data_scope_role ON role_data_scope(role_id);

CREATE TABLE tool_type (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(128) NOT NULL,
    adapter_code    VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE cleansing_profile (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(128) NOT NULL,
    description     VARCHAR(512),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE mapping_rule (
    id              BIGSERIAL PRIMARY KEY,
    profile_id      BIGINT NOT NULL REFERENCES cleansing_profile(id) ON DELETE CASCADE,
    source_path     VARCHAR(256) NOT NULL,
    target_field    VARCHAR(128) NOT NULL,
    transform       VARCHAR(64),
    required_flag   BOOLEAN NOT NULL DEFAULT FALSE,
    sort_order      INT NOT NULL DEFAULT 100
);

CREATE INDEX idx_mapping_rule_profile ON mapping_rule(profile_id);

CREATE TABLE tool_instance (
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(64) NOT NULL UNIQUE,
    name            VARCHAR(128) NOT NULL,
    tool_type_id    BIGINT NOT NULL REFERENCES tool_type(id),
    base_url        VARCHAR(512),
    auth_config     JSONB,
    cleansing_profile_id BIGINT REFERENCES cleansing_profile(id),
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE raw_finding (
    id              BIGSERIAL PRIMARY KEY,
    tool_instance_id VARCHAR(64) NOT NULL,
    external_id     VARCHAR(128) NOT NULL,
    payload         JSONB NOT NULL,
    sync_job_id     BIGINT REFERENCES sync_job(id),
    scan_task_id    BIGINT REFERENCES scan_task(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_raw_tool_external UNIQUE (tool_instance_id, external_id)
);

CREATE INDEX idx_raw_finding_task ON raw_finding(scan_task_id);

-- Seed org / users / roles
INSERT INTO org_unit (id, code, name, parent_id, sort_order, status, source) VALUES
(1, 'ROOT', '总行', NULL, 0, 'ACTIVE', 'MANUAL'),
(2, 'SEC', '信息安全部', 1, 10, 'ACTIVE', 'MANUAL'),
(3, 'DEV', '研发中心', 1, 20, 'ACTIVE', 'MANUAL');

INSERT INTO sys_user (id, username, display_name, email, org_unit_id, status, source) VALUES
(1, 'admin', '系统管理员', 'admin@example.com', 2, 'ACTIVE', 'MANUAL'),
(2, 'dev_owner', '研发负责人', 'dev@example.com', 3, 'ACTIVE', 'MANUAL'),
(3, 'sec_analyst', '安全分析员', 'sec@example.com', 2, 'ACTIVE', 'MANUAL');

INSERT INTO role (id, code, name, description) VALUES
(1, 'PLATFORM_ADMIN', '平台管理员', '全部数据可见'),
(2, 'APP_OWNER', '应用负责人', '仅手机银行应用系统'),
(3, 'SUBSYSTEM_OWNER', '子系统负责人', '仅转账子系统');

INSERT INTO user_role (user_id, role_id) VALUES
(1, 1),
(2, 2),
(3, 3);

INSERT INTO role_data_scope (role_id, scope_type, scope_id) VALUES
(1, 'ALL', NULL),
(2, 'APP_SYSTEM', 1),
(3, 'APP_SUBSYSTEM', 1);

-- Tool + cleansing (SonarQube-like adapter for Phase 1)
INSERT INTO cleansing_profile (id, code, name, description) VALUES
(1, 'SONAR_DEFAULT', 'SonarQube 默认清洗', '基础字段映射 + 严重级别转换');

INSERT INTO mapping_rule (profile_id, source_path, target_field, transform, required_flag, sort_order) VALUES
(1, 'key', 'externalId', NULL, TRUE, 10),
(1, 'message', 'title', NULL, TRUE, 20),
(1, 'severity', 'severityLevel', 'SEVERITY_UPPER', TRUE, 30),
(1, 'rule', 'vendorVulnId', NULL, FALSE, 40),
(1, 'component', 'location', NULL, FALSE, 50),
(1, 'type', 'vulnType', NULL, FALSE, 60),
(1, 'projectAssetId', 'projectAssetId', 'TO_LONG', FALSE, 70),
(1, 'appSystemId', 'appSystemId', 'TO_LONG', FALSE, 80),
(1, 'appSubsystemId', 'appSubsystemId', 'TO_LONG', FALSE, 90);

INSERT INTO tool_type (id, code, name, adapter_code) VALUES
(1, 'SONARQUBE', 'SonarQube', 'sonarqube'),
(2, 'MOCK', 'Mock Adapter', 'mock');

INSERT INTO tool_instance (id, code, name, tool_type_id, base_url, cleansing_profile_id, status, auth_config) VALUES
(1, 'sonar-01', 'SonarQube-演示实例', 1, 'http://127.0.0.1:9000', 1, 'ACTIVE', '{"token":"demo"}'),
(2, 'mock-01', 'Mock-演示实例', 2, NULL, 1, 'ACTIVE', '{}');

SELECT setval('org_unit_id_seq', (SELECT MAX(id) FROM org_unit));
SELECT setval('sys_user_id_seq', (SELECT MAX(id) FROM sys_user));
SELECT setval('role_id_seq', (SELECT MAX(id) FROM role));
SELECT setval('role_data_scope_id_seq', (SELECT MAX(id) FROM role_data_scope));
SELECT setval('tool_type_id_seq', (SELECT MAX(id) FROM tool_type));
SELECT setval('cleansing_profile_id_seq', (SELECT MAX(id) FROM cleansing_profile));
SELECT setval('mapping_rule_id_seq', (SELECT MAX(id) FROM mapping_rule));
SELECT setval('tool_instance_id_seq', (SELECT MAX(id) FROM tool_instance));
