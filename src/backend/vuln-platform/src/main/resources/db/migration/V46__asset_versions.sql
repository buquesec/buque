-- 应用系统 / 子系统版本历史；任务可关联具体版本
CREATE TABLE IF NOT EXISTS app_system_version (
    id              BIGSERIAL PRIMARY KEY,
    app_system_id   BIGINT NOT NULL REFERENCES app_system(id) ON DELETE CASCADE,
    version         VARCHAR(64) NOT NULL,
    remark          VARCHAR(512),
    is_latest       BOOLEAN NOT NULL DEFAULT FALSE,
    released_at     TIMESTAMPTZ,
    created_by      BIGINT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_app_system_version UNIQUE (app_system_id, version)
);

CREATE INDEX IF NOT EXISTS idx_app_system_version_system ON app_system_version(app_system_id);
CREATE INDEX IF NOT EXISTS idx_app_system_version_latest ON app_system_version(app_system_id, is_latest);

CREATE TABLE IF NOT EXISTS app_subsystem_version (
    id                 BIGSERIAL PRIMARY KEY,
    app_subsystem_id   BIGINT NOT NULL REFERENCES app_subsystem(id) ON DELETE CASCADE,
    version            VARCHAR(64) NOT NULL,
    remark             VARCHAR(512),
    is_latest          BOOLEAN NOT NULL DEFAULT FALSE,
    released_at        TIMESTAMPTZ,
    created_by         BIGINT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_app_subsystem_version UNIQUE (app_subsystem_id, version)
);

CREATE INDEX IF NOT EXISTS idx_app_subsystem_version_sub ON app_subsystem_version(app_subsystem_id);
CREATE INDEX IF NOT EXISTS idx_app_subsystem_version_latest ON app_subsystem_version(app_subsystem_id, is_latest);

ALTER TABLE scan_task
    ADD COLUMN IF NOT EXISTS app_system_version_id BIGINT,
    ADD COLUMN IF NOT EXISTS app_system_version VARCHAR(64),
    ADD COLUMN IF NOT EXISTS app_subsystem_version_id BIGINT,
    ADD COLUMN IF NOT EXISTS app_subsystem_version VARCHAR(64);

-- 版本维护权限（复用资产编辑角色范围）
INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
  ('asset.app-systems.versions'),
  ('asset.app-subsystems.versions')
) AS t(code)
WHERE (
    r.code IN ('PLATFORM_ADMIN', 'ADMIN')
    OR EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code IN ('asset.app-systems.edit', 'asset.app-subsystems.edit', 'asset.app-systems', 'asset.app-subsystems')
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x WHERE x.role_id = r.id AND x.menu_code = t.code
  );

-- 为已有系统/子系统补一条初始版本（若无）
INSERT INTO app_system_version (app_system_id, version, remark, is_latest, released_at, created_at)
SELECT s.id, '1.0.0', '初始版本', TRUE, NOW(), NOW()
FROM app_system s
WHERE NOT EXISTS (
  SELECT 1 FROM app_system_version v WHERE v.app_system_id = s.id
);

INSERT INTO app_subsystem_version (app_subsystem_id, version, remark, is_latest, released_at, created_at)
SELECT sub.id, '1.0.0', '初始版本', TRUE, NOW(), NOW()
FROM app_subsystem sub
WHERE NOT EXISTS (
  SELECT 1 FROM app_subsystem_version v WHERE v.app_subsystem_id = sub.id
);
