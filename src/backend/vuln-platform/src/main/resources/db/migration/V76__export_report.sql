-- 报告中心：漏洞列表导出、工单整改清单、扫描任务结果
CREATE TABLE export_report (
    id            BIGSERIAL PRIMARY KEY,
    report_no     VARCHAR(64)  NOT NULL UNIQUE,
    report_type   VARCHAR(32)  NOT NULL,
    title         VARCHAR(512) NOT NULL,
    status        VARCHAR(32)  NOT NULL DEFAULT 'READY',
    file_rel_path VARCHAR(512) NOT NULL,
    download_name VARCHAR(256) NOT NULL,
    item_count    INT          NOT NULL DEFAULT 0,
    source_mode   VARCHAR(32),
    source_id     BIGINT,
    source_ref    VARCHAR(128),
    created_by    BIGINT REFERENCES sys_user (id),
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_export_report_created ON export_report (created_at DESC);
CREATE INDEX idx_export_report_type ON export_report (report_type);
CREATE INDEX idx_export_report_source ON export_report (report_type, source_id);

INSERT INTO export_report (
    report_no, report_type, title, status, file_rel_path, download_name,
    item_count, source_mode, source_id, source_ref, created_by, created_at
)
SELECT
    'WOCL-' || wo.ticket_no,
    'WORK_ORDER',
    COALESCE(NULLIF(TRIM(wo.title), ''), '漏洞整改清单') || '（整改清单）',
    'READY',
    'work-order-checklists/' || wo.checklist_file_name,
    '漏洞整改清单-' || wo.ticket_no || '.xlsx',
    COALESCE((
        SELECT COUNT(*) FROM work_order_item i
        WHERE i.work_order_id = wo.id AND i.active = TRUE
    ), 0),
    'WORK_ORDER',
    wo.id,
    wo.ticket_no,
    wo.created_by,
    COALESCE(wo.checklist_generated_at, wo.created_at)
FROM work_order wo
WHERE wo.checklist_file_name IS NOT NULL
  AND TRIM(wo.checklist_file_name) <> ''
  AND NOT EXISTS (
      SELECT 1 FROM export_report r
      WHERE r.report_type = 'WORK_ORDER' AND r.source_id = wo.id
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, t.code
FROM role_menu rm
CROSS JOIN (VALUES
    ('vuln.report'),
    ('vuln.list.export')
) AS t(code)
WHERE rm.menu_code IN ('vuln.list', 'vuln.report')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'discovery.tasks.export'
FROM role_menu rm
WHERE rm.menu_code IN ('discovery.tasks', 'discovery.tasks.sync', 'discovery.tasks.pull')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'discovery.tasks.export'
  );
