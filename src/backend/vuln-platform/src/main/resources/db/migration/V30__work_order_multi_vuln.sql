-- One remediation report -> one work order with multiple vulnerability items

CREATE TABLE work_order_item (
    id                  BIGSERIAL PRIMARY KEY,
    work_order_id       BIGINT NOT NULL REFERENCES work_order(id) ON DELETE CASCADE,
    vulnerability_id    BIGINT NOT NULL REFERENCES vulnerability(id),
    active              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (work_order_id, vulnerability_id)
);

CREATE INDEX idx_wo_item_wo ON work_order_item(work_order_id);
CREATE INDEX idx_wo_item_vuln ON work_order_item(vulnerability_id);
CREATE UNIQUE INDEX uq_wo_item_active_vuln ON work_order_item(vulnerability_id) WHERE active = TRUE;

-- Backfill: each existing work order becomes one item
INSERT INTO work_order_item (work_order_id, vulnerability_id, active, created_at)
SELECT w.id, w.vulnerability_id, (w.status = 'ACTIVE'), w.created_at
FROM work_order w
WHERE NOT EXISTS (
    SELECT 1 FROM work_order_item i WHERE i.work_order_id = w.id AND i.vulnerability_id = w.vulnerability_id
);

-- Consolidate multi-WO reports: keep oldest ACTIVE WO per report, move items, close extras
WITH ranked AS (
    SELECT id, remediation_report_id,
           ROW_NUMBER() OVER (PARTITION BY remediation_report_id ORDER BY id) AS rn
    FROM work_order
    WHERE remediation_report_id IS NOT NULL
),
keepers AS (
    SELECT id, remediation_report_id FROM ranked WHERE rn = 1
),
dupes AS (
    SELECT id, remediation_report_id FROM ranked WHERE rn > 1
)
UPDATE work_order_item i
SET work_order_id = k.id,
    active = CASE WHEN w.status = 'ACTIVE' THEN TRUE ELSE FALSE END
FROM dupes d
JOIN keepers k ON k.remediation_report_id = d.remediation_report_id
JOIN work_order w ON w.id = d.id
WHERE i.work_order_id = d.id
  AND NOT EXISTS (
      SELECT 1 FROM work_order_item x
      WHERE x.work_order_id = k.id AND x.vulnerability_id = i.vulnerability_id
  );

WITH ranked AS (
    SELECT id, remediation_report_id,
           ROW_NUMBER() OVER (PARTITION BY remediation_report_id ORDER BY id) AS rn
    FROM work_order
    WHERE remediation_report_id IS NOT NULL
),
keepers AS (
    SELECT id, remediation_report_id FROM ranked WHERE rn = 1
)
UPDATE remediation_report_item ri
SET work_order_id = k.id
FROM keepers k
WHERE ri.report_id = k.remediation_report_id
  AND ri.item_status = 'INCLUDED';

WITH ranked AS (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY remediation_report_id ORDER BY id) AS rn
    FROM work_order
    WHERE remediation_report_id IS NOT NULL
)
UPDATE work_order w
SET status = 'CLOSED',
    closed_at = COALESCE(w.closed_at, now()),
    updated_at = now(),
    pending_approval_id = NULL
FROM ranked r
WHERE w.id = r.id AND r.rn > 1 AND w.status = 'ACTIVE';

WITH ranked AS (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY remediation_report_id ORDER BY id) AS rn
    FROM work_order
    WHERE remediation_report_id IS NOT NULL
)
UPDATE work_order_item i
SET active = FALSE
FROM ranked r
WHERE i.work_order_id = r.id AND r.rn > 1;

-- Deactivate duplicate active items that may remain after merge collisions
UPDATE work_order_item i
SET active = FALSE
WHERE i.active = TRUE
  AND i.id <> (
      SELECT MIN(x.id) FROM work_order_item x
      WHERE x.vulnerability_id = i.vulnerability_id AND x.active = TRUE
  );

ALTER TABLE remediation_report
    ADD COLUMN IF NOT EXISTS work_order_id BIGINT REFERENCES work_order(id);

UPDATE remediation_report r
SET work_order_id = w.id
FROM (
    SELECT remediation_report_id, MIN(id) AS id
    FROM work_order
    WHERE remediation_report_id IS NOT NULL
    GROUP BY remediation_report_id
) w
WHERE r.id = w.remediation_report_id
  AND r.work_order_id IS NULL;

-- Drop per-vuln unique on work_order header; membership is via work_order_item
DROP INDEX IF EXISTS uq_wo_active_vuln;
