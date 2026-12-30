ALTER TABLE work_order_approval
    ADD COLUMN IF NOT EXISTS countersign_user_ids jsonb NOT NULL DEFAULT '[]'::jsonb;
