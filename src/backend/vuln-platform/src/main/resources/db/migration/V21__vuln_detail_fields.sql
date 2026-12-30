-- Enrich vulnerability with common security finding fields
ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS description       TEXT,
    ADD COLUMN IF NOT EXISTS impact            TEXT,
    ADD COLUMN IF NOT EXISTS remediation       TEXT,
    ADD COLUMN IF NOT EXISTS evidence          TEXT,
    ADD COLUMN IF NOT EXISTS references_text   TEXT,
    ADD COLUMN IF NOT EXISTS cwe_id            VARCHAR(64),
    ADD COLUMN IF NOT EXISTS cvss_score        NUMERIC(4,1),
    ADD COLUMN IF NOT EXISTS cvss_vector       VARCHAR(128),
    ADD COLUMN IF NOT EXISTS affected_component VARCHAR(512),
    ADD COLUMN IF NOT EXISTS protocol          VARCHAR(64),
    ADD COLUMN IF NOT EXISTS request_method    VARCHAR(16),
    ADD COLUMN IF NOT EXISTS port              INT;
