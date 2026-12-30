-- 同一条仅由防重复规则判定，去掉来源身份唯一约束
DROP INDEX IF EXISTS uq_vuln_source_scope;

-- 主规则增加「同一工具实例」匹配字段（已有则不重复追加）
UPDATE ingest_skip_rule
SET match_fields = match_fields || '["tool_instance_id"]'::jsonb
WHERE id = 1
  AND COALESCE(match_fields::text, '[]') NOT LIKE '%tool_instance_id%';
