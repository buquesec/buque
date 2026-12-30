-- Split project_time into start_date / end_date
ALTER TABLE project_asset
    ADD COLUMN IF NOT EXISTS start_date DATE,
    ADD COLUMN IF NOT EXISTS end_date DATE;

-- Best-effort migrate "YYYY-MM ~ YYYY-MM" style values
UPDATE project_asset
SET
    start_date = to_date(trim(split_part(project_time, '~', 1)) || '-01', 'YYYY-MM-DD'),
    end_date = to_date(trim(split_part(project_time, '~', 2)) || '-01', 'YYYY-MM-DD')
WHERE project_time IS NOT NULL
  AND project_time LIKE '%~%'
  AND trim(split_part(project_time, '~', 1)) ~ '^\d{4}-\d{2}$'
  AND trim(split_part(project_time, '~', 2)) ~ '^\d{4}-\d{2}$';

-- Also accept ISO dates "YYYY-MM-DD ~ YYYY-MM-DD"
UPDATE project_asset
SET
    start_date = to_date(trim(split_part(project_time, '~', 1)), 'YYYY-MM-DD'),
    end_date = to_date(trim(split_part(project_time, '~', 2)), 'YYYY-MM-DD')
WHERE start_date IS NULL
  AND project_time IS NOT NULL
  AND project_time LIKE '%~%'
  AND trim(split_part(project_time, '~', 1)) ~ '^\d{4}-\d{2}-\d{2}$'
  AND trim(split_part(project_time, '~', 2)) ~ '^\d{4}-\d{2}-\d{2}$';

ALTER TABLE project_asset DROP COLUMN IF EXISTS project_time;
