-- 应用系统 / 系统模块的仓库地址。仅负责人与平台管理员通过接口可见。

CREATE TABLE asset_repo (
    id           BIGSERIAL PRIMARY KEY,
    scope_type   VARCHAR(32)   NOT NULL,
    scope_id     BIGINT        NOT NULL,
    repo_type    VARCHAR(16)   NOT NULL,
    repo_url     VARCHAR(1024) NOT NULL,
    branch       VARCHAR(256),
    username     VARCHAR(256),
    password     VARCHAR(512),
    remark       VARCHAR(512),
    created_by   BIGINT,
    updated_by   BIGINT,
    created_at   TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_asset_repo_scope CHECK (scope_type IN ('APP_SYSTEM', 'APP_SUBSYSTEM')),
    CONSTRAINT ck_asset_repo_type CHECK (repo_type IN ('GIT', 'SVN'))
);

CREATE INDEX idx_asset_repo_scope ON asset_repo (scope_type, scope_id);
