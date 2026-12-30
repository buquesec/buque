-- Scan tool categories for vulnerability / asset data scope
CREATE TABLE source_type (
    id          BIGSERIAL PRIMARY KEY,
    code        VARCHAR(64) NOT NULL UNIQUE,
    name        VARCHAR(128) NOT NULL,
    sort_order  INT NOT NULL DEFAULT 0,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO source_type (id, code, name, sort_order) VALUES
(1, 'SAST', 'SAST', 10),
(2, 'IAST', 'IAST', 20),
(3, 'SCA', 'SCA', 30),
(4, 'PENTEST', '渗透测试', 40),
(5, 'DAST', 'WEB漏洞扫描', 50);

SELECT setval('source_type_id_seq', (SELECT MAX(id) FROM source_type));

ALTER TABLE tool_type
    ADD COLUMN source_type_id BIGINT REFERENCES source_type(id);

UPDATE tool_type SET source_type_id = 1 WHERE code IN ('SONARQUBE', 'MOCK');

ALTER TABLE vulnerability
    ADD COLUMN source_type_id BIGINT REFERENCES source_type(id);

CREATE INDEX idx_vulnerability_source_type ON vulnerability(source_type_id);

-- Backfill: tool instance → tool type → source type; manual → 渗透测试
UPDATE vulnerability v
SET source_type_id = tt.source_type_id
FROM tool_instance ti
JOIN tool_type tt ON tt.id = ti.tool_type_id
WHERE v.tool_instance_id = ti.code
  AND tt.source_type_id IS NOT NULL
  AND v.source_type_id IS NULL;

UPDATE vulnerability
SET source_type_id = 4
WHERE source_type_id IS NULL
  AND (tool_instance_id IS NULL OR tool_instance_id = 'manual' OR tool_instance_id LIKE 'manual-%');
