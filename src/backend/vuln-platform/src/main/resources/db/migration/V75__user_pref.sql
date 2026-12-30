-- 登录账号个人偏好（列表列、后续筛选视图等）
CREATE TABLE user_pref (
    user_id    BIGINT       NOT NULL REFERENCES sys_user (id) ON DELETE CASCADE,
    pref_key   VARCHAR(64)  NOT NULL,
    pref_value JSONB        NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, pref_key)
);
