-- Reassign vulnerability org snapshots and app_system dept
-- 手机银行(SYS-MOBILE id=1) -> 渠道开发 (KF-QUDAO id=17)
-- 核心系统及其他 -> 内部开发 (KF-NB id=18)

UPDATE app_system SET dept_id = 17, updated_at = now() WHERE id = 1;
UPDATE app_system SET dept_id = 18, updated_at = now() WHERE id = 2;

UPDATE vulnerability
SET org_unit_id = 17,
    org_unit_code = 'KF-QUDAO',
    org_unit_name = '渠道开发',
    updated_at = now()
WHERE app_system_id = 1;

UPDATE vulnerability
SET org_unit_id = 18,
    org_unit_code = 'KF-NB',
    org_unit_name = '内部开发',
    updated_at = now()
WHERE app_system_id IS DISTINCT FROM 1;
