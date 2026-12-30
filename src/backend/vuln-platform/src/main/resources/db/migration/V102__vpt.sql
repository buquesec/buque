-- 优先级分数由定时任务或手动计算写入，不在入库事务里计算。
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS vpt_score INT;
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS vpt_level VARCHAR(4);
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS vpt_factors JSONB;
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS vpt_calculated_at TIMESTAMPTZ;
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS epss_score NUMERIC(8, 5);

CREATE TABLE IF NOT EXISTS kev_cve (
    cve_id       VARCHAR(32) PRIMARY KEY,
    vuln_name    VARCHAR(512),
    date_added   DATE,
    synced_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vpt_run (
    id               BIGSERIAL PRIMARY KEY,
    scope            VARCHAR(16) NOT NULL,
    scope_id         BIGINT,
    status           VARCHAR(16) NOT NULL,
    message          TEXT,
    processed_count  INT NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_vpt_run_status ON vpt_run (status);
