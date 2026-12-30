-- 映射规则增加转换配置（枚举/数组对照表）
ALTER TABLE mapping_rule
    ADD COLUMN IF NOT EXISTS transform_config JSONB;

-- Sonar 默认：严重级别枚举 → 平台枚举
UPDATE mapping_rule
SET transform = 'VALUE_MAP',
    transform_config = '{
      "map": {
        "BLOCKER": "CRITICAL",
        "CRITICAL": "CRITICAL",
        "MAJOR": "HIGH",
        "HIGH": "HIGH",
        "MINOR": "MEDIUM",
        "MEDIUM": "MEDIUM",
        "INFO": "LOW",
        "LOW": "LOW"
      },
      "default": "MEDIUM",
      "caseInsensitive": true
    }'::jsonb
WHERE profile_id = (SELECT id FROM cleansing_profile WHERE code = 'SONAR_DEFAULT')
  AND source_path = 'severity'
  AND target_field = 'severityLevel';
