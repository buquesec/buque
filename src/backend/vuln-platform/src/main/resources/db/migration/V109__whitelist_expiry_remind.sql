ALTER TABLE notification_event ADD COLUMN IF NOT EXISTS lead_days INT;
ALTER TABLE notification_event ADD COLUMN IF NOT EXISTS remind_times INT;

INSERT INTO notification_event (
  code, name, description, enabled, skip_self, title_template, body_template, placeholders, sort_order, lead_days, remind_times
) VALUES (
  'WHITELIST_EXPIRING',
  '白名单到期提醒',
  '有到期日的白名单进入提前期后，按次数通知规则创建人。永久白名单不提醒。',
  TRUE, TRUE,
  '白名单即将到期',
  '白名单规则 {ruleNo} 将于 {expiresAt} 到期，剩余 {daysLeftText}。原因：{reason}。请及时续期或安排处置。',
  'ruleNo, expiresAt, daysLeft, daysLeftText, reason',
  70, 7, 3
) ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS whitelist_expiry_remind (
  id BIGSERIAL PRIMARY KEY,
  rule_id BIGINT NOT NULL REFERENCES vuln_whitelist_rule(id) ON DELETE CASCADE,
  sent_on DATE NOT NULL,
  sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (rule_id, sent_on)
);
