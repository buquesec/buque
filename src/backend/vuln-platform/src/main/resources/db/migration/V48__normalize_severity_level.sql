-- 严重级别统一为平台英文码 CRITICAL/HIGH/MEDIUM/LOW（筛选与统计依赖此约定）

-- 修正 Sonar 默认清洗：勿映射成中文标签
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
        "LOW": "LOW",
        "严重": "CRITICAL",
        "超危": "CRITICAL",
        "高危": "HIGH",
        "中危": "MEDIUM",
        "低危": "LOW"
      },
      "default": "MEDIUM",
      "caseInsensitive": true
    }'::jsonb
WHERE profile_id = (SELECT id FROM cleansing_profile WHERE code = 'SONAR_DEFAULT')
  AND source_path = 'severity'
  AND target_field = 'severityLevel';

-- 历史数据回填
UPDATE vulnerability SET severity_level = 'CRITICAL'
WHERE severity_level IN ('严重', '超危', 'CRITICAL', 'BLOCKER');
UPDATE vulnerability SET severity_level = 'HIGH'
WHERE severity_level IN ('高危', '高', 'HIGH', 'MAJOR');
UPDATE vulnerability SET severity_level = 'MEDIUM'
WHERE severity_level IN ('中危', '中', 'MEDIUM', 'MINOR');
UPDATE vulnerability SET severity_level = 'LOW'
WHERE severity_level IN ('低危', '低', 'LOW', 'INFO');

UPDATE scan_finding SET severity_level = 'CRITICAL'
WHERE severity_level IN ('严重', '超危', 'CRITICAL', 'BLOCKER');
UPDATE scan_finding SET severity_level = 'HIGH'
WHERE severity_level IN ('高危', '高', 'HIGH', 'MAJOR');
UPDATE scan_finding SET severity_level = 'MEDIUM'
WHERE severity_level IN ('中危', '中', 'MEDIUM', 'MINOR');
UPDATE scan_finding SET severity_level = 'LOW'
WHERE severity_level IN ('低危', '低', 'LOW', 'INFO');
