CREATE TABLE vuln_tag (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(32)  NOT NULL,
    color       VARCHAR(16)  NOT NULL,
    enabled     BOOLEAN      NOT NULL DEFAULT TRUE,
    sort_order  INT          NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX ux_vuln_tag_name_lower ON vuln_tag (lower(name));

CREATE TABLE vuln_tag_rel (
    vuln_id     BIGINT      NOT NULL REFERENCES vulnerability(id) ON DELETE CASCADE,
    tag_id      BIGINT      NOT NULL REFERENCES vuln_tag(id),
    created_by  BIGINT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (vuln_id, tag_id)
);

CREATE INDEX idx_vuln_tag_rel_tag ON vuln_tag_rel (tag_id);

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, c.menu_code
FROM role r
CROSS JOIN (VALUES ('system.vuln-tags')) AS c(menu_code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = c.menu_code
  );
