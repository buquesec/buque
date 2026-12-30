-- 扫描入库后：任务历史发现过、本次未再上报 → 自动关闭
CREATE TABLE IF NOT EXISTS vuln_auto_close_rule (
    id              BIGINT PRIMARY KEY,
    enabled         BOOLEAN      NOT NULL DEFAULT FALSE,
    match_fields    JSONB        NOT NULL DEFAULT '["external_id"]'::jsonb,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO vuln_auto_close_rule (id, enabled, match_fields, created_at, updated_at)
VALUES (1, FALSE, '["external_id"]'::jsonb, NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

ALTER TABLE sync_job
    ADD COLUMN IF NOT EXISTS auto_closed_count INT NOT NULL DEFAULT 0;
