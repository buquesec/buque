-- 未接入的工具示例实例停用，界面仅保留 SonarQube
UPDATE tool_instance ti
SET status = 'DISABLED',
    updated_at = NOW()
FROM tool_type tt
WHERE ti.tool_type_id = tt.id
  AND UPPER(tt.code) <> 'SONARQUBE'
  AND ti.status = 'ACTIVE';
