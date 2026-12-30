-- Restore complete stage + transition example on STD_DISPOSITION draft
-- (covers environments where draft was overwritten by a minimal smoke-test snapshot)

UPDATE workflow_version wv
SET snapshot_json = '{"stages":[{"code":"PENDING","name":"待确认","sortOrder":1,"type":"INITIAL","allowReassign":true},{"code":"FIXING","name":"修复中","sortOrder":2,"type":"IN_PROGRESS","allowReassign":true},{"code":"VERIFIED","name":"已验证","sortOrder":3,"type":"IN_PROGRESS","allowReassign":false},{"code":"CLOSED","name":"已关闭","sortOrder":4,"type":"TERMINAL","allowReassign":false},{"code":"FALSE_POSITIVE","name":"误报","sortOrder":5,"type":"ABNORMAL_TERMINAL","allowReassign":false}],"transitions":[{"from":"PENDING","to":"FIXING","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"NONE"},{"from":"FIXING","to":"VERIFIED","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"OPTIONAL"},{"from":"VERIFIED","to":"CLOSED","type":"FORWARD","trigger":"RESCAN_PASS","condition":"","approvalRequired":false,"remarkRequired":"NONE","attachmentRequired":"NONE"},{"from":"VERIFIED","to":"FIXING","type":"BACKWARD","trigger":"RESCAN_FAIL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"REQUIRED"},{"from":"PENDING","to":"FALSE_POSITIVE","type":"ABNORMAL","trigger":"MANUAL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"OPTIONAL"}]}',
    updated_at = NOW()
FROM workflow w
WHERE wv.workflow_id = w.id
  AND w.code = 'STD_DISPOSITION'
  AND wv.status = 'DRAFT';
