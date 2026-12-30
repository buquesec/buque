-- 站内信：事件文案配置 + 用户消息
CREATE TABLE notification_event (
  code VARCHAR(64) PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  description VARCHAR(512),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  skip_self BOOLEAN NOT NULL DEFAULT TRUE,
  title_template VARCHAR(256) NOT NULL,
  body_template VARCHAR(2048) NOT NULL,
  placeholders VARCHAR(1024),
  sort_order INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO notification_event (
  code, name, description, enabled, skip_self, title_template, body_template, placeholders, sort_order
) VALUES
(
  'WORK_ORDER_NEW',
  '新工单',
  '单条或批量发起处置、拆单后续工单时，通知当前处理人。',
  TRUE, TRUE,
  '新工单待处理',
  '您有新的漏洞处置工单 {ticketNo}：《{title}》。当前阶段：{stageName}，共 {itemCount} 条。请及时处理。{remarkLine}',
  'ticketNo, title, stageName, itemCount, actorName, remark, remarkLine',
  10
),
(
  'WORK_ORDER_REASSIGN',
  '工单转派（新处理人）',
  '工单转派成功后通知新处理人。',
  TRUE, TRUE,
  '工单已转派给您',
  '工单 {ticketNo}《{title}》已由 {actorName} 转派给您。当前阶段：{stageName}。{remarkLine}',
  'ticketNo, title, stageName, actorName, newAssigneeName, remark, remarkLine',
  20
),
(
  'WORK_ORDER_REASSIGN_FROM',
  '工单转派（原处理人）',
  '工单转派成功后通知原处理人。',
  TRUE, TRUE,
  '工单已转出',
  '工单 {ticketNo}《{title}》已转派给 {newAssigneeName}。',
  'ticketNo, title, stageName, actorName, newAssigneeName',
  30
),
(
  'APPROVAL_PENDING',
  '工单待审批',
  '提交需审批的流转后，通知每位审批人。',
  TRUE, TRUE,
  '工单待您审批',
  '工单 {ticketNo}《{title}》待您审批：{fromStageName} → {toStageName}。提交人：{submitterName}。{remarkLine}',
  'ticketNo, title, fromStageName, toStageName, submitterName, actorName, remark, remarkLine',
  40
),
(
  'APPROVAL_PASSED',
  '流转审批通过',
  '审批通过且阶段已变更后，通知提交人。',
  TRUE, TRUE,
  '流转审批已通过',
  '工单 {ticketNo} 的流转审批已通过，已进入「{toStageName}」。',
  'ticketNo, title, fromStageName, toStageName, actorName',
  50
),
(
  'APPROVAL_REJECTED',
  '流转审批驳回',
  '审批驳回后通知提交人。',
  TRUE, TRUE,
  '流转审批已驳回',
  '工单 {ticketNo} 的流转审批已被 {actorName} 驳回。{remarkLine}当前仍为「{fromStageName}」。',
  'ticketNo, title, fromStageName, toStageName, actorName, remark, remarkLine',
  60
);

CREATE TABLE in_app_message (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL,
  event_code VARCHAR(64) NOT NULL,
  title VARCHAR(256) NOT NULL,
  body VARCHAR(2048) NOT NULL,
  link_path VARCHAR(512),
  work_order_id BIGINT,
  actor_id BIGINT,
  read_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_in_app_message_user_created
  ON in_app_message (user_id, created_at DESC);

CREATE INDEX idx_in_app_message_user_unread
  ON in_app_message (user_id)
  WHERE read_at IS NULL;

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'notify.inbox'
FROM role_menu rm
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu x
    WHERE x.role_id = rm.role_id AND x.menu_code = 'notify.inbox'
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
    ('system.notifications'),
    ('system.notifications.edit')
) AS t(code)
WHERE r.code IN ('PLATFORM_ADMIN', 'ADMIN')
  AND NOT EXISTS (
    SELECT 1 FROM role_menu rm
    WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'system.notifications'
FROM role_menu rm
WHERE rm.menu_code IN ('system.config', 'system.password-policy')
  AND NOT EXISTS (
    SELECT 1 FROM role_menu x
    WHERE x.role_id = rm.role_id AND x.menu_code = 'system.notifications'
  );
