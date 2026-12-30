-- 一次战役可以挂多个编号或组件。

CREATE TABLE IF NOT EXISTS vuln_campaign_key (
    id              BIGSERIAL PRIMARY KEY,
    campaign_id     BIGINT       NOT NULL REFERENCES vuln_campaign (id),
    group_type      VARCHAR(32)  NOT NULL,
    group_key       VARCHAR(512) NOT NULL,
    component_name  VARCHAR(256),
    fixed_version   VARCHAR(128)
);

CREATE INDEX IF NOT EXISTS idx_campaign_key_campaign ON vuln_campaign_key (campaign_id);
