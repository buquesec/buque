-- 入库幂等以 (tool_instance_id, external_id) 为准；
-- 不同位置/实例不得因同一第三方规则编号（vendor_vuln_id）合并为一条。
UPDATE ingest_skip_rule
SET enabled = FALSE,
    name = CASE
        WHEN id = 1 THEN '同子系统第三方编号去重（已停用：改用外部ID唯一）'
        WHEN id = 2 THEN '同应用系统第三方编号去重（已停用：改用外部ID唯一）'
        ELSE name
    END
WHERE match_fields::text LIKE '%vendor_vuln_id%';
