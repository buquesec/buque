-- 密码策略（单例）+ 用户密码更换跟踪
CREATE TABLE IF NOT EXISTS password_policy (
    id                       BIGINT PRIMARY KEY,
    min_length               INT          NOT NULL DEFAULT 8,
    require_upper            BOOLEAN      NOT NULL DEFAULT TRUE,
    require_lower            BOOLEAN      NOT NULL DEFAULT TRUE,
    require_digit            BOOLEAN      NOT NULL DEFAULT TRUE,
    require_special          BOOLEAN      NOT NULL DEFAULT TRUE,
    idle_timeout_minutes     INT          NOT NULL DEFAULT 30,
    max_lifetime_minutes     INT          NOT NULL DEFAULT 480,
    password_expire_days     INT          NOT NULL DEFAULT 0,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO password_policy (
    id, min_length, require_upper, require_lower, require_digit, require_special,
    idle_timeout_minutes, max_lifetime_minutes, password_expire_days, created_at, updated_at
) VALUES (
    1, 8, TRUE, TRUE, TRUE, TRUE, 30, 480, 0, NOW(), NOW()
) ON CONFLICT (id) DO NOTHING;

ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE sys_user
SET password_changed_at = COALESCE(password_changed_at, updated_at, created_at, NOW())
WHERE password_changed_at IS NULL;

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
    ('system.password-policy'),
    ('system.password-policy.edit')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'system.password-policy'
FROM role_menu rm
WHERE rm.menu_code = 'system.config'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'system.password-policy'
  );
