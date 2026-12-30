-- Store department snapshot on vulnerability (no live FK to org_unit).
-- Ingest writes id+code+name once; org tree changes / deletes no longer block or rewrite history.

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS org_unit_code VARCHAR(64),
    ADD COLUMN IF NOT EXISTS org_unit_name VARCHAR(256);

ALTER TABLE vulnerability
    DROP CONSTRAINT IF EXISTS vulnerability_org_unit_id_fkey;

COMMENT ON COLUMN vulnerability.org_unit_id IS 'Department id snapshot at ingest (no FK; historical)';
COMMENT ON COLUMN vulnerability.org_unit_code IS 'Department code snapshot at ingest';
COMMENT ON COLUMN vulnerability.org_unit_name IS 'Department name snapshot at ingest';

-- Prefer app_system.dept_id
UPDATE vulnerability v
SET org_unit_id = s.dept_id,
    org_unit_code = o.code,
    org_unit_name = o.name
FROM app_system s
JOIN org_unit o ON o.id = s.dept_id
WHERE v.app_system_id = s.id
  AND s.dept_id IS NOT NULL;

-- Else project owner dept (only where still empty)
UPDATE vulnerability v
SET org_unit_id = p.owner_dept_id,
    org_unit_code = o.code,
    org_unit_name = o.name
FROM project_asset p
JOIN org_unit o ON o.id = p.owner_dept_id
WHERE v.project_asset_id = p.id
  AND v.org_unit_id IS NULL
  AND p.owner_dept_id IS NOT NULL;

-- Fill code/name for rows that already had org_unit_id
UPDATE vulnerability v
SET org_unit_code = o.code,
    org_unit_name = o.name
FROM org_unit o
WHERE v.org_unit_id = o.id
  AND (v.org_unit_code IS NULL OR v.org_unit_name IS NULL);
