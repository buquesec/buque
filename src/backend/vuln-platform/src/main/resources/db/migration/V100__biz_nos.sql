-- 业务编号：内部主键仍是数字，界面展示英文前缀 + 日期 + 序号。
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS vuln_no VARCHAR(32);
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS task_no VARCHAR(32);

UPDATE vulnerability
SET vuln_no = 'VUL-' || to_char(created_at AT TIME ZONE 'Asia/Shanghai', 'YYYYMMDD') || '-' || lpad(id::text, 8, '0')
WHERE vuln_no IS NULL OR btrim(vuln_no) = '';

UPDATE scan_task
SET task_no = 'TSK-' || to_char(created_at AT TIME ZONE 'Asia/Shanghai', 'YYYYMMDD') || '-' || lpad(id::text, 8, '0')
WHERE task_no IS NULL OR btrim(task_no) = '';

ALTER TABLE vulnerability ALTER COLUMN vuln_no SET NOT NULL;
ALTER TABLE scan_task ALTER COLUMN task_no SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS ux_vulnerability_vuln_no ON vulnerability (vuln_no);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scan_task_task_no ON scan_task (task_no);

CREATE OR REPLACE FUNCTION assign_vuln_no() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.vuln_no IS NULL OR btrim(NEW.vuln_no) = '' THEN
    NEW.vuln_no := 'VUL-' || to_char(COALESCE(NEW.created_at, now()) AT TIME ZONE 'Asia/Shanghai', 'YYYYMMDD')
      || '-' || lpad(NEW.id::text, 8, '0');
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION assign_task_no() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.task_no IS NULL OR btrim(NEW.task_no) = '' THEN
    NEW.task_no := 'TSK-' || to_char(COALESCE(NEW.created_at, now()) AT TIME ZONE 'Asia/Shanghai', 'YYYYMMDD')
      || '-' || lpad(NEW.id::text, 8, '0');
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_vulnerability_vuln_no ON vulnerability;
CREATE TRIGGER trg_vulnerability_vuln_no
  BEFORE INSERT ON vulnerability
  FOR EACH ROW EXECUTE FUNCTION assign_vuln_no();

DROP TRIGGER IF EXISTS trg_scan_task_task_no ON scan_task;
CREATE TRIGGER trg_scan_task_task_no
  BEFORE INSERT ON scan_task
  FOR EACH ROW EXECUTE FUNCTION assign_task_no();
