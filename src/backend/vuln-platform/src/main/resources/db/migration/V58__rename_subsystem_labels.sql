-- Display-name rename: 应用子系统 / 子系统 → 系统模块 (API/table names unchanged)
UPDATE ingest_skip_rule
SET name = replace(name, '子系统', '系统模块')
WHERE name LIKE '%子系统%';

UPDATE role
SET name = replace(name, '子系统', '系统模块')
WHERE name LIKE '%子系统%';
