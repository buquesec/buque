-- BASIC_ISO_DATE 会把时区偏移写进编号，如 VUL-20261102+0800-00000411。改回 VUL-yyyyMMdd-8位序号。
UPDATE vulnerability
SET vuln_no = regexp_replace(vuln_no, '^(VUL-\d{8})\+\d{4}-(.+)$', '\1-\2')
WHERE vuln_no ~ '\+\d{4}-';

UPDATE scan_task
SET task_no = regexp_replace(task_no, '^(TSK-\d{8})\+\d{4}-(.+)$', '\1-\2')
WHERE task_no ~ '\+\d{4}-';
