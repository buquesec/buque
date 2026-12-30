-- Open-source / SCA component vulnerability fields
ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS ghsa_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS osv_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS published_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS vuln_intel_status VARCHAR(32),
    ADD COLUMN IF NOT EXISTS component_name VARCHAR(256),
    ADD COLUMN IF NOT EXISTS affected_version_range VARCHAR(256),
    ADD COLUMN IF NOT EXISTS fixed_version VARCHAR(128),
    ADD COLUMN IF NOT EXISTS cpe VARCHAR(512),
    ADD COLUMN IF NOT EXISTS dependency_scope VARCHAR(32),
    ADD COLUMN IF NOT EXISTS attack_vector VARCHAR(16);

COMMENT ON COLUMN vulnerability.published_at IS 'Advisory publish time (≠ discovered_at)';
COMMENT ON COLUMN vulnerability.vuln_intel_status IS 'PUBLIC|FIXED|HAS_POC|IN_THE_WILD';
COMMENT ON COLUMN vulnerability.dependency_scope IS 'DIRECT|TRANSITIVE';

-- Backfill component_name from affected_component when empty
UPDATE vulnerability
SET component_name = affected_component
WHERE component_name IS NULL
  AND affected_component IS NOT NULL
  AND affected_component <> '';

CREATE INDEX IF NOT EXISTS idx_vuln_component_name ON vulnerability(component_name)
    WHERE component_name IS NOT NULL AND component_name <> '';

-- Demo: if any SCA-sourced rows exist without component fields, leave as-is (UI shows empty SCA block).
-- Mapping rule (app-layer): component_name ↔ affected_component synced on SCA write;
-- discovered_at = system/tool discovery; published_at = advisory publish time.
