CREATE TABLE IF NOT EXISTS work_order_attachment (
    id BIGSERIAL PRIMARY KEY,
    work_order_id BIGINT NOT NULL REFERENCES work_order (id),
    stage_code VARCHAR(64),
    file_name VARCHAR(512) NOT NULL,
    file_size BIGINT NOT NULL,
    content_type VARCHAR(128),
    storage_key VARCHAR(512) NOT NULL,
    uploaded_by BIGINT,
    uploaded_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wo_attach_wo ON work_order_attachment (work_order_id);
