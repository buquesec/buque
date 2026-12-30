-- 同类漏洞战役：一次限期整治，成员仍各自走工单。

CREATE TABLE IF NOT EXISTS vuln_campaign (
    id                   BIGSERIAL PRIMARY KEY,
    name                 VARCHAR(256) NOT NULL,
    group_type           VARCHAR(32)  NOT NULL,
    group_key            VARCHAR(512) NOT NULL,
    component_name       VARCHAR(256),
    fixed_version        VARCHAR(128),
    deadline             DATE         NOT NULL,
    description          TEXT,
    include_whitelisted  BOOLEAN      NOT NULL DEFAULT FALSE,
    status               VARCHAR(32)  NOT NULL DEFAULT 'OPEN',
    created_by           BIGINT,
    created_at           TIMESTAMPTZ  NOT NULL,
    updated_at           TIMESTAMPTZ  NOT NULL,
    closed_at            TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS vuln_campaign_item (
    id                   BIGSERIAL PRIMARY KEY,
    campaign_id          BIGINT       NOT NULL REFERENCES vuln_campaign (id),
    vulnerability_id     BIGINT       NOT NULL,
    work_order_id        BIGINT,
    created_work_order   BOOLEAN      NOT NULL DEFAULT FALSE,
    UNIQUE (campaign_id, vulnerability_id)
);

CREATE INDEX IF NOT EXISTS idx_campaign_item_vuln ON vuln_campaign_item (vulnerability_id);
CREATE INDEX IF NOT EXISTS idx_campaign_status ON vuln_campaign (status, created_at DESC);

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT r.role_id, c.menu_code
FROM role_menu r
CROSS JOIN (VALUES ('vuln.campaign'), ('vuln.campaign.manage')) AS c(menu_code)
WHERE r.menu_code = 'vuln.list'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.role_id AND x.menu_code = c.menu_code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, c.menu_code
FROM role r
CROSS JOIN (VALUES ('vuln.campaign'), ('vuln.campaign.manage')) AS c(menu_code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = r.id AND x.menu_code = c.menu_code
  );
