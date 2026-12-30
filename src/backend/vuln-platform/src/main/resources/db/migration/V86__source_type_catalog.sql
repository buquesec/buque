-- Configurable platform vulnerability types (source_type)
ALTER TABLE source_type
    ADD COLUMN IF NOT EXISTS built_in BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE source_type SET built_in = TRUE
WHERE code IN ('SAST', 'IAST', 'SCA', 'PENTEST', 'DAST');

UPDATE source_type
SET name = 'Web扫描'
WHERE code = 'DAST';

-- Optional per-finding type from raw payload (must match a configured type code or name)
INSERT INTO mapping_rule (profile_id, source_path, target_field, transform, required_flag, sort_order)
SELECT p.id, v.source_path, v.target_field, v.transform, v.required_flag, v.sort_order
FROM cleansing_profile p
CROSS JOIN (VALUES
    ('sourceType', 'sourceTypeCode', NULL, FALSE, 145),
    ('sourceTypeCode', 'sourceTypeCode', NULL, FALSE, 146),
    ('来源类型', 'sourceTypeCode', NULL, FALSE, 147)
) AS v(source_path, target_field, transform, required_flag, sort_order)
WHERE p.code IN ('SONAR_DEFAULT', 'SARIF_DEFAULT', 'FORTIFY_DEFAULT', 'CHECKMARX_DEFAULT', 'IAST_DEFAULT', 'SCA_DEFAULT')
  AND NOT EXISTS (
      SELECT 1 FROM mapping_rule mr
      WHERE mr.profile_id = p.id AND mr.source_path = v.source_path AND mr.target_field = v.target_field
  );
