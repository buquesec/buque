-- Expand asset tables to match HTML prototype drawer/list fields

ALTER TABLE project_asset
    ADD COLUMN IF NOT EXISTS phase VARCHAR(64),
    ADD COLUMN IF NOT EXISTS build_method VARCHAR(64),
    ADD COLUMN IF NOT EXISTS project_time VARCHAR(128),
    ADD COLUMN IF NOT EXISTS description TEXT,
    ADD COLUMN IF NOT EXISTS owner_dept_id BIGINT REFERENCES org_unit(id),
    ADD COLUMN IF NOT EXISTS pm_user_id BIGINT REFERENCES sys_user(id),
    ADD COLUMN IF NOT EXISTS tech_manager_user_id BIGINT REFERENCES sys_user(id),
    ADD COLUMN IF NOT EXISTS biz_manager_user_id BIGINT REFERENCES sys_user(id);

ALTER TABLE app_system
    ADD COLUMN IF NOT EXISTS system_type VARCHAR(64),
    ADD COLUMN IF NOT EXISTS description TEXT,
    ADD COLUMN IF NOT EXISTS dept_id BIGINT REFERENCES org_unit(id),
    ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES sys_user(id),
    ADD COLUMN IF NOT EXISTS cert_level VARCHAR(32),
    ADD COLUMN IF NOT EXISTS internet_facing BOOLEAN;

ALTER TABLE app_subsystem
    ADD COLUMN IF NOT EXISTS subsystem_type VARCHAR(64),
    ADD COLUMN IF NOT EXISTS status VARCHAR(32),
    ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES sys_user(id),
    ADD COLUMN IF NOT EXISTS alias_names VARCHAR(512);

-- Normalize app_system status to prototype Chinese labels
UPDATE app_system SET status = '活跃' WHERE status IS NULL OR UPPER(status) IN ('ACTIVE', 'ENABLED', 'ONLINE');
UPDATE app_system SET status = '下线' WHERE UPPER(status) IN ('INACTIVE', 'OFFLINE', 'DISABLED');
UPDATE app_system SET status = '规划中' WHERE UPPER(status) IN ('PLANNED', 'PLANNING');

UPDATE app_subsystem SET status = '活跃' WHERE status IS NULL OR status = '';

-- Demo enrichment for existing seed rows
UPDATE project_asset SET
    phase = COALESCE(phase, '建设'),
    build_method = COALESCE(build_method, '自建'),
    project_time = COALESCE(project_time, '2024-01 ~ 2025-06'),
    description = COALESCE(description, '演示项目'),
    owner_dept_id = COALESCE(owner_dept_id, 3),
    pm_user_id = COALESCE(pm_user_id, 2),
    tech_manager_user_id = COALESCE(tech_manager_user_id, 2),
    biz_manager_user_id = COALESCE(biz_manager_user_id, 1)
WHERE id = 2;

UPDATE project_asset SET
    owner_dept_id = COALESCE(owner_dept_id, 3),
    pm_user_id = COALESCE(pm_user_id, 2)
WHERE id = 1;

UPDATE app_system SET
    system_type = COALESCE(system_type, '渠道应用'),
    description = COALESCE(description, '面向个人客户的移动银行渠道'),
    dept_id = COALESCE(dept_id, 3),
    owner_user_id = COALESCE(owner_user_id, 2),
    cert_level = COALESCE(cert_level, '三级'),
    internet_facing = COALESCE(internet_facing, TRUE)
WHERE id = 1;

UPDATE app_system SET
    system_type = COALESCE(system_type, '核心系统'),
    description = COALESCE(description, '核心账务与交易系统'),
    dept_id = COALESCE(dept_id, 3),
    owner_user_id = COALESCE(owner_user_id, 2),
    cert_level = COALESCE(cert_level, '四级'),
    internet_facing = COALESCE(internet_facing, FALSE)
WHERE id = 2;

UPDATE app_subsystem SET
    subsystem_type = COALESCE(subsystem_type, '后端 API'),
    owner_user_id = COALESCE(owner_user_id, 2),
    alias_names = COALESCE(alias_names, 'transfer-api, mobile-bank-transfer')
WHERE id = 1;

UPDATE app_subsystem SET
    subsystem_type = COALESCE(subsystem_type, '后端 API'),
    owner_user_id = COALESCE(owner_user_id, 2)
WHERE id = 2;

UPDATE app_subsystem SET
    subsystem_type = COALESCE(subsystem_type, '微服务'),
    owner_user_id = COALESCE(owner_user_id, 2)
WHERE id = 3;
