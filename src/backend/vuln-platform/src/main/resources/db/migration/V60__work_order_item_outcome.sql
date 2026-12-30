ALTER TABLE work_order_item
    ADD COLUMN IF NOT EXISTS outcome VARCHAR(32) NOT NULL DEFAULT 'FOLLOW';
ALTER TABLE work_order_item
    ADD COLUMN IF NOT EXISTS split_to_work_order_id BIGINT REFERENCES work_order (id);

ALTER TABLE work_order
    ADD COLUMN IF NOT EXISTS split_from_work_order_id BIGINT REFERENCES work_order (id);

CREATE INDEX IF NOT EXISTS idx_wo_split_from ON work_order (split_from_work_order_id);
