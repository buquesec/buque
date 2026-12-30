-- 漏洞基线 + 白名单：表结构、漏洞冗余标记、菜单权限

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS in_baseline BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS is_whitelisted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS whitelist_rule_id BIGINT,
    ADD COLUMN IF NOT EXISTS whitelist_expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_vuln_pending_track
    ON vulnerability (disposition_status, in_baseline, is_whitelisted)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS vuln_baseline (
    id              BIGSERIAL PRIMARY KEY,
    name            VARCHAR(256) NOT NULL,
    scope_type      VARCHAR(32)  NOT NULL,
    scope_id        BIGINT       NOT NULL,
    status          VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    description     TEXT,
    source_scan_task_id BIGINT,
    created_by      BIGINT,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vuln_baseline_scope
    ON vuln_baseline (scope_type, scope_id, status);

CREATE TABLE IF NOT EXISTS vuln_baseline_item (
    id                BIGSERIAL PRIMARY KEY,
    baseline_id       BIGINT       NOT NULL REFERENCES vuln_baseline (id),
    vulnerability_id  BIGINT       NOT NULL REFERENCES vulnerability (id),
    plan_fix_at     DATE,
    plan_note         TEXT,
    item_status       VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    joined_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    removed_at        TIMESTAMPTZ,
    updated_by        BIGINT,
    CONSTRAINT uq_baseline_vuln UNIQUE (baseline_id, vulnerability_id)
);

CREATE INDEX IF NOT EXISTS idx_baseline_item_vuln
    ON vuln_baseline_item (vulnerability_id, item_status);
CREATE INDEX IF NOT EXISTS idx_baseline_item_baseline
    ON vuln_baseline_item (baseline_id, item_status);

CREATE TABLE IF NOT EXISTS vuln_whitelist_rule (
    id                       BIGSERIAL PRIMARY KEY,
    rule_no                  VARCHAR(64)  NOT NULL,
    title                    VARCHAR(256),
    scope_type               VARCHAR(32)  NOT NULL,
    scope_project_id         BIGINT,
    scope_app_system_id      BIGINT,
    scope_app_subsystem_id   BIGINT,
    match_type               VARCHAR(32)  NOT NULL,
    match_cve                VARCHAR(64),
    match_vuln_type          VARCHAR(128),
    match_fingerprint        VARCHAR(256),
    match_vendor_vuln_id     VARCHAR(128),
    match_tool_instance_id   VARCHAR(64),
    match_vulnerability_id   BIGINT,
    expires_at               TIMESTAMPTZ,
    reason                   TEXT         NOT NULL,
    attachment_count         INT          NOT NULL DEFAULT 0,
    status                   VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_by               BIGINT,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    revoked_by               BIGINT,
    revoked_at               TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_whitelist_rule_no ON vuln_whitelist_rule (rule_no);
CREATE INDEX IF NOT EXISTS idx_whitelist_status ON vuln_whitelist_rule (status, expires_at);
CREATE INDEX IF NOT EXISTS idx_whitelist_match_vuln ON vuln_whitelist_rule (match_vulnerability_id)
    WHERE match_vulnerability_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_whitelist_match_cve ON vuln_whitelist_rule (match_cve)
    WHERE match_cve IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_whitelist_match_vendor ON vuln_whitelist_rule (match_vendor_vuln_id)
    WHERE match_vendor_vuln_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS vuln_whitelist_attachment (
    id                 BIGSERIAL PRIMARY KEY,
    whitelist_rule_id  BIGINT       NOT NULL REFERENCES vuln_whitelist_rule (id),
    file_name          VARCHAR(512) NOT NULL,
    file_size          BIGINT       NOT NULL DEFAULT 0,
    content_type       VARCHAR(128),
    storage_key        VARCHAR(512) NOT NULL,
    uploaded_by        BIGINT,
    uploaded_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 菜单权限：有漏洞列表权限的角色获得查看；管理默认 PLATFORM_ADMIN
INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, t.code
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list') r
CROSS JOIN (VALUES
    ('vuln.baseline'),
    ('vuln.baseline.view'),
    ('vuln.whitelist'),
    ('vuln.whitelist.view')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = t.code
);

INSERT INTO role_menu (role_id, menu_code)
SELECT 1, t.code
FROM (VALUES
    ('vuln.baseline.manage'),
    ('vuln.whitelist.manage'),
    ('vuln.whitelist.permanent'),
    ('vuln.detail.baseline'),
    ('vuln.detail.whitelist'),
    ('vuln.list.baseline'),
    ('vuln.list.whitelist')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
