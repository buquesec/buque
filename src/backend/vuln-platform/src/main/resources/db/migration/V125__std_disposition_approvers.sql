-- 标准处置流程已把误报、复测退回设成要审批，已发布快照却没写审批人，提交即失败。
-- 只给「要审批且审批角色、审批用户都空着」的边补上平台管理员。已经填过的不改。
-- 工单按流程版本 id 读快照，补上后已在办的单不用重开。

UPDATE workflow_version wv
SET snapshot_json = (
        SELECT jsonb_set(
                   wv.snapshot_json::jsonb,
                   '{transitions}',
                   COALESCE((
                       SELECT jsonb_agg(
                                  CASE
                                      WHEN COALESCE((elem->>'approvalRequired')::boolean, false)
                                       AND COALESCE(jsonb_array_length(elem->'approverRoleCodes'), 0) = 0
                                       AND COALESCE(jsonb_array_length(elem->'approverUserIds'), 0) = 0
                                      THEN jsonb_set(elem, '{approverRoleCodes}', '["PLATFORM_ADMIN"]'::jsonb, true)
                                      ELSE elem
                                  END
                                  ORDER BY ord)
                       FROM jsonb_array_elements(wv.snapshot_json::jsonb -> 'transitions')
                                WITH ORDINALITY AS t(elem, ord)
                   ), '[]'::jsonb)
               )::text
    ),
    updated_at = NOW()
FROM workflow w
WHERE wv.workflow_id = w.id
  AND w.code = 'STD_DISPOSITION'
  AND jsonb_typeof(wv.snapshot_json::jsonb -> 'transitions') = 'array';
