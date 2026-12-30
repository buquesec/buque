-- Work-order handler timeline (current + historical handlers)

CREATE TABLE IF NOT EXISTS work_order_handler_log (
    id                  BIGSERIAL PRIMARY KEY,
    work_order_id       BIGINT NOT NULL REFERENCES work_order(id) ON DELETE CASCADE,
    event_type          VARCHAR(32) NOT NULL,
    actor_id            BIGINT REFERENCES sys_user(id),
    from_assignee_id    BIGINT REFERENCES sys_user(id),
    to_assignee_id      BIGINT REFERENCES sys_user(id),
    from_stage          VARCHAR(64),
    to_stage            VARCHAR(64),
    remark              TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_wo_handler_wo ON work_order_handler_log(work_order_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_wo_handler_assignee ON work_order_handler_log(to_assignee_id);

-- Backfill: creation + current assignee as initial handlers
INSERT INTO work_order_handler_log (work_order_id, event_type, actor_id, to_assignee_id, to_stage, remark, created_at)
SELECT w.id, 'CREATE', w.created_by, w.assignee_id, w.current_stage_code,
       '历史回填：工单创建', w.created_at
FROM work_order w
WHERE NOT EXISTS (
    SELECT 1 FROM work_order_handler_log h WHERE h.work_order_id = w.id AND h.event_type = 'CREATE'
);

INSERT INTO work_order_handler_log (work_order_id, event_type, actor_id, to_assignee_id, to_stage, remark, created_at)
SELECT w.id, 'ASSIGN', w.created_by, w.assignee_id, w.current_stage_code,
       '历史回填：初始负责人', w.created_at
FROM work_order w
WHERE w.assignee_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM work_order_handler_log h
    WHERE h.work_order_id = w.id AND h.event_type = 'ASSIGN'
  );
