-- False-positive / risk-accepted as marks; disposition process history

ALTER TABLE vulnerability
    ADD COLUMN IF NOT EXISTS false_positive_mark BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS risk_accepted_mark BOOLEAN NOT NULL DEFAULT FALSE;

-- Legacy: treat standalone FALSE_POSITIVE / ACCEPTED statuses as closed + mark
UPDATE vulnerability
SET false_positive_mark = TRUE,
    disposition_status = 'CLOSED',
    closed_at = COALESCE(closed_at, updated_at, NOW())
WHERE disposition_status = 'FALSE_POSITIVE';

UPDATE vulnerability
SET risk_accepted_mark = TRUE,
    disposition_status = 'CLOSED',
    closed_at = COALESCE(closed_at, updated_at, NOW())
WHERE disposition_status = 'ACCEPTED';

CREATE TABLE vuln_disposition_history (
    id                      BIGSERIAL PRIMARY KEY,
    vuln_id                 BIGINT NOT NULL REFERENCES vulnerability(id) ON DELETE CASCADE,
    from_status             VARCHAR(32),
    to_status               VARCHAR(32) NOT NULL,
    action_code             VARCHAR(64) NOT NULL,
    action_title            VARCHAR(128) NOT NULL,
    remark                  TEXT,
    false_positive_mark     BOOLEAN NOT NULL DEFAULT FALSE,
    risk_accepted_mark      BOOLEAN NOT NULL DEFAULT FALSE,
    workflow_id             BIGINT,
    workflow_version_id     BIGINT,
    workflow_stage_code     VARCHAR(64),
    operator_id             BIGINT,
    operator_username       VARCHAR(64),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_vuln_disp_hist_vuln ON vuln_disposition_history(vuln_id, created_at DESC);
