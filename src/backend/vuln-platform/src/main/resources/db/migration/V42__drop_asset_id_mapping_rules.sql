-- 资产归属改由同步任务填写，清洗映射不再配置项目/系统/子系统 ID
DELETE FROM mapping_rule
WHERE target_field IN ('projectAssetId', 'appSystemId', 'appSubsystemId');
