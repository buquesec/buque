-- Fix Chinese display for workflow seed data using encoding-safe escapes.
-- JSON \uXXXX sequences are ASCII in SQL and decode correctly via Jackson.

UPDATE workflow
SET name = U&'\6807\51C6\5904\7F6E\6D41\7A0B',
    description = U&'\5E73\53F0\9ED8\8BA4\6F0F\6D1E\5904\7F6E\6D41\7A0B\FF1A\5F85\786E\8BA4 \2192 \4FEE\590D\4E2D \2192 \5DF2\9A8C\8BC1 \2192 \5DF2\5173\95ED',
    updated_at = NOW()
WHERE code = 'STD_DISPOSITION';

UPDATE workflow_binding_rule
SET name = U&'SCA \9ED8\8BA4',
    updated_at = NOW()
WHERE id = 1 AND tool_type_code = 'SCA';

UPDATE workflow_binding_rule
SET name = U&'SAST \9ED8\8BA4',
    updated_at = NOW()
WHERE id = 2 AND tool_type_code = 'SAST';

UPDATE workflow_version wv
SET snapshot_json = '{"stages":[{"code":"PENDING","name":"\u5f85\u786e\u8ba4","sortOrder":1,"type":"INITIAL","allowReassign":true},{"code":"FIXING","name":"\u4fee\u590d\u4e2d","sortOrder":2,"type":"IN_PROGRESS","allowReassign":true},{"code":"VERIFIED","name":"\u5df2\u9a8c\u8bc1","sortOrder":3,"type":"IN_PROGRESS","allowReassign":false},{"code":"CLOSED","name":"\u5df2\u5173\u95ed","sortOrder":4,"type":"TERMINAL","allowReassign":false},{"code":"FALSE_POSITIVE","name":"\u8bef\u62a5","sortOrder":5,"type":"ABNORMAL_TERMINAL","allowReassign":false}],"transitions":[{"from":"PENDING","to":"FIXING","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"NONE"},{"from":"FIXING","to":"VERIFIED","type":"FORWARD","trigger":"MANUAL","condition":"","approvalRequired":false,"remarkRequired":"OPTIONAL","attachmentRequired":"OPTIONAL"},{"from":"VERIFIED","to":"CLOSED","type":"FORWARD","trigger":"RESCAN_PASS","condition":"","approvalRequired":false,"remarkRequired":"NONE","attachmentRequired":"NONE"},{"from":"VERIFIED","to":"FIXING","type":"BACKWARD","trigger":"RESCAN_FAIL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"REQUIRED"},{"from":"PENDING","to":"FALSE_POSITIVE","type":"ABNORMAL","trigger":"MANUAL","condition":"","approvalRequired":true,"remarkRequired":"REQUIRED","attachmentRequired":"OPTIONAL"}]}',
    updated_at = NOW()
FROM workflow w
WHERE wv.workflow_id = w.id
  AND w.code = 'STD_DISPOSITION';
