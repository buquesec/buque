-- 各事件「可用变量」与该条默认文案、收信人对齐。
-- 转派给新处理人时用「给您」，不再列出 newAssigneeName（那是原处理人那条用的）。
UPDATE notification_event SET
  placeholders = 'ticketNo, title, stageName, itemCount, actorName, remarkLine',
  updated_at = NOW()
WHERE code = 'WORK_ORDER_NEW';

UPDATE notification_event SET
  placeholders = 'ticketNo, title, stageName, actorName, remarkLine',
  updated_at = NOW()
WHERE code = 'WORK_ORDER_REASSIGN';

UPDATE notification_event SET
  placeholders = 'ticketNo, title, stageName, actorName, newAssigneeName',
  updated_at = NOW()
WHERE code = 'WORK_ORDER_REASSIGN_FROM';

UPDATE notification_event SET
  placeholders = 'ticketNo, title, fromStageName, toStageName, submitterName, remarkLine',
  updated_at = NOW()
WHERE code = 'APPROVAL_PENDING';

UPDATE notification_event SET
  placeholders = 'ticketNo, title, fromStageName, toStageName, actorName',
  updated_at = NOW()
WHERE code = 'APPROVAL_PASSED';

UPDATE notification_event SET
  placeholders = 'ticketNo, title, fromStageName, toStageName, actorName, remarkLine',
  updated_at = NOW()
WHERE code = 'APPROVAL_REJECTED';
