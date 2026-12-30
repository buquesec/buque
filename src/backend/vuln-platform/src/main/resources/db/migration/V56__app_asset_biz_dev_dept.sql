-- Split 归属部门 into 业务部门 (biz) and 开发部门 (dev) on app_system and app_subsystem.
-- Keep app_system.dept_id in sync with biz_dept_id for existing consumers.

ALTER TABLE app_system
    ADD COLUMN IF NOT EXISTS biz_dept_id BIGINT REFERENCES org_unit(id),
    ADD COLUMN IF NOT EXISTS dev_dept_id BIGINT REFERENCES org_unit(id);

ALTER TABLE app_subsystem
    ADD COLUMN IF NOT EXISTS biz_dept_id BIGINT REFERENCES org_unit(id),
    ADD COLUMN IF NOT EXISTS dev_dept_id BIGINT REFERENCES org_unit(id);

UPDATE app_system
SET biz_dept_id = COALESCE(biz_dept_id, dept_id),
    dev_dept_id = COALESCE(dev_dept_id, dept_id);

UPDATE app_subsystem sub
SET biz_dept_id = COALESCE(sub.biz_dept_id, sys.biz_dept_id, sys.dept_id),
    dev_dept_id = COALESCE(sub.dev_dept_id, sys.dev_dept_id, sys.dept_id)
FROM app_system sys
WHERE sub.app_system_id = sys.id;
