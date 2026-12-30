-- 监管漏洞自动关联规则（字段启用与优先级）
CREATE TABLE IF NOT EXISTS regulatory_match_rule (
    id              BIGINT PRIMARY KEY,
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    match_fields    JSONB        NOT NULL DEFAULT '["cve_id","vendor_vuln_id","cnvd_id","cnnvd_id"]'::jsonb,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO regulatory_match_rule (id, enabled, match_fields, created_at, updated_at)
VALUES (1, TRUE, '["cve_id","vendor_vuln_id","cnvd_id","cnnvd_id"]'::jsonb, NOW(), NOW())
ON CONFLICT (id) DO NOTHING;
