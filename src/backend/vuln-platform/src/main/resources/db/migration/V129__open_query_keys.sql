-- 对接系统只给开放查询发密钥，不是扫描工具实例。
CREATE TABLE IF NOT EXISTS open_integration (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(128) NOT NULL,
    status      VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
    created_at  TIMESTAMPTZ  NOT NULL,
    created_by  BIGINT
);

-- 查询密钥。库里只存哈希和前缀，按哈希查找，不用口令哈希当查找键。
CREATE TABLE IF NOT EXISTS open_query_key (
    id              BIGSERIAL PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    key_prefix      VARCHAR(16)  NOT NULL,
    key_hash        VARCHAR(64)  NOT NULL,
    bind_type       VARCHAR(16)  NOT NULL,
    user_id         BIGINT,
    integration_id  BIGINT,
    -- 仅对接系统密钥使用。账号密钥跟人员当前数据范围，不写这列。
    scope_all       BOOLEAN      NOT NULL DEFAULT FALSE,
    status          VARCHAR(16)  NOT NULL,
    issued_at       TIMESTAMPTZ  NOT NULL,
    issued_by       BIGINT,
    disabled_at     TIMESTAMPTZ,
    CONSTRAINT uq_open_query_key_hash UNIQUE (key_hash),
    CONSTRAINT ck_open_query_key_bind CHECK (
        (bind_type = 'USER' AND user_id IS NOT NULL AND integration_id IS NULL)
        OR (bind_type = 'INTEGRATION' AND integration_id IS NOT NULL AND user_id IS NULL)
    )
);

-- 同一账号、同一对接系统同时只留一把有效密钥。
CREATE UNIQUE INDEX IF NOT EXISTS uq_open_query_key_user_active
    ON open_query_key (user_id)
    WHERE bind_type = 'USER' AND status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS uq_open_query_key_integration_active
    ON open_query_key (integration_id)
    WHERE bind_type = 'INTEGRATION' AND status = 'ACTIVE';

-- 对接系统密钥勾选的项目 / 应用系统 / 系统模块。没勾且不是全部时不能查。
CREATE TABLE IF NOT EXISTS open_query_key_scope (
    id          BIGSERIAL PRIMARY KEY,
    key_id      BIGINT      NOT NULL REFERENCES open_query_key (id),
    scope_type  VARCHAR(16) NOT NULL,
    scope_id    BIGINT      NOT NULL,
    CONSTRAINT uq_open_query_key_scope UNIQUE (key_id, scope_type, scope_id)
);

CREATE INDEX IF NOT EXISTS idx_open_query_key_scope_key ON open_query_key_scope (key_id);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, c.menu_code
FROM role r
CROSS JOIN (VALUES
    ('system.users.queryKeys'),
    ('system.users.queryKeys.issue'),
    ('system.users.queryKeys.disable'),
    ('system.users.integrations')
) AS c(menu_code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = c.menu_code
  );
