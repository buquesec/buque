ALTER TABLE notification_event ADD COLUMN IF NOT EXISTS remind_targets VARCHAR(64);

UPDATE notification_event
SET remind_targets = 'OWNER',
    description = '有到期日的白名单进入提前期后，按配置的对象和次数发送站内信。永久白名单不提醒。'
WHERE code = 'WHITELIST_EXPIRING'
  AND (remind_targets IS NULL OR btrim(remind_targets) = '');
