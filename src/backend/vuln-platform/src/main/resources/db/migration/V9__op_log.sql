-- Operation / audit logs
CREATE TABLE op_log (
    id                  BIGSERIAL PRIMARY KEY,
    category            VARCHAR(32) NOT NULL,
    level               VARCHAR(16) NOT NULL,
    action              VARCHAR(64) NOT NULL,
    title               VARCHAR(256) NOT NULL,
    detail              TEXT,
    success             BOOLEAN NOT NULL DEFAULT TRUE,
    operator_id         BIGINT,
    operator_username   VARCHAR(64),
    client_ip           VARCHAR(64),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_op_log_created ON op_log(created_at DESC);
CREATE INDEX idx_op_log_category ON op_log(category);
CREATE INDEX idx_op_log_level ON op_log(level);
CREATE INDEX idx_op_log_action ON op_log(action);

COMMENT ON COLUMN op_log.category IS 'AUTH/ORG/USER/ROLE/VULN/ASSET/SYSTEM';
COMMENT ON COLUMN op_log.level IS 'INFO/WARN/ERROR/CRITICAL';

-- Grant log menu to platform admin
INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code FROM (VALUES
  ('system.logs'),
  ('system.logs.query'),
  ('system.org.delete')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
