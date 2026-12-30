-- 平台 APP 更新包：上传验签记录；程序文件在存储目录，不进业务库
CREATE TABLE IF NOT EXISTS platform_update_pack (
    id                 BIGSERIAL PRIMARY KEY,
    kind               VARCHAR(16)  NOT NULL DEFAULT 'APP',
    original_filename  VARCHAR(255) NOT NULL,
    to_version         VARCHAR(64)  NOT NULL,
    from_version_min   VARCHAR(64),
    status             VARCHAR(32)  NOT NULL,
    sha256             VARCHAR(64),
    size_bytes         BIGINT,
    staging_relpath    VARCHAR(512),
    jar_relpath        VARCHAR(512),
    frontend_relpath   VARCHAR(512),
    manifest           JSONB,
    verify_message     TEXT,
    apply_command      TEXT,
    error_message      TEXT,
    uploaded_by        BIGINT,
    applied_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_platform_update_pack_created
    ON platform_update_pack (created_at DESC);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
    ('system.update'),
    ('system.update.upload'),
    ('system.update.apply')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'system.update'
FROM role_menu rm
WHERE rm.menu_code IN ('system.config')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'system.update'
  );
