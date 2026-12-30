-- 监管漏洞台账、命中关联、漏洞冗余标记与权限

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS is_regulatory BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS regulatory_source VARCHAR(64),
    ADD COLUMN IF NOT EXISTS cnvd_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS cnnvd_id VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_vuln_regulatory
    ON vulnerability (is_regulatory, regulatory_source)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS regulatory_vuln (
    id                      BIGSERIAL PRIMARY KEY,
    reg_no                  VARCHAR(64)  NOT NULL,
    title                   VARCHAR(512) NOT NULL,
    cve_id                  VARCHAR(64),
    cnvd_id                 VARCHAR(64),
    cnnvd_id                VARCHAR(64),
    vendor_vuln_id          VARCHAR(128),
    agency                  VARCHAR(64)  NOT NULL,
    source_type             VARCHAR(64)  NOT NULL,
    doc_no                  VARCHAR(256),
    notice_name             VARCHAR(512),
    issued_at               DATE,
    severity                VARCHAR(16),
    vuln_type               VARCHAR(128),
    affected_component      VARCHAR(512),
    affected_version_range  VARCHAR(256),
    investigate_deadline    DATE,
    fix_deadline            DATE,
    apply_year              INT,
    batch_label             VARCHAR(128),
    investigate_scope       TEXT,
    remediation_req         TEXT,
    reference_url           TEXT,
    status                  VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_by              BIGINT,
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_regulatory_vuln_reg_no ON regulatory_vuln (reg_no);
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_status ON regulatory_vuln (status, issued_at);
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_agency ON regulatory_vuln (agency, source_type);
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_cve ON regulatory_vuln (cve_id)
    WHERE cve_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_vendor ON regulatory_vuln (vendor_vuln_id)
    WHERE vendor_vuln_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_cnvd ON regulatory_vuln (cnvd_id)
    WHERE cnvd_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_regulatory_vuln_cnnvd ON regulatory_vuln (cnnvd_id)
    WHERE cnnvd_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS regulatory_vuln_hit (
    id                 BIGSERIAL PRIMARY KEY,
    regulatory_id      BIGINT       NOT NULL REFERENCES regulatory_vuln (id) ON DELETE CASCADE,
    vulnerability_id   BIGINT       NOT NULL REFERENCES vulnerability (id),
    match_type         VARCHAR(32)  NOT NULL,
    created_by         BIGINT,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_regulatory_vuln_hit UNIQUE (regulatory_id, vulnerability_id)
);

CREATE INDEX IF NOT EXISTS idx_reg_hit_vuln ON regulatory_vuln_hit (vulnerability_id);
CREATE INDEX IF NOT EXISTS idx_reg_hit_reg ON regulatory_vuln_hit (regulatory_id);

-- 有漏洞列表权限的角色可查看台账；维护默认 PLATFORM_ADMIN
INSERT INTO role_menu (role_id, menu_code)
SELECT r.role_id, t.code
FROM (SELECT DISTINCT role_id FROM role_menu WHERE menu_code = 'vuln.list') r
CROSS JOIN (VALUES
    ('vuln.regulatory')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.role_id AND x.menu_code = t.code
);

INSERT INTO role_menu (role_id, menu_code)
SELECT 1, t.code
FROM (VALUES
    ('vuln.regulatory.manage')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
