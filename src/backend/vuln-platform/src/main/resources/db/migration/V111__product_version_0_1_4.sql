UPDATE system_config
SET product_version = '0.1.4',
    updated_at = NOW()
WHERE id = 1;

UPDATE notification_event
SET description = '有到期日的白名单进入提前期后，按配置的对象和次数发送站内信。永久白名单不提醒。'
WHERE code = 'WHITELIST_EXPIRING';
