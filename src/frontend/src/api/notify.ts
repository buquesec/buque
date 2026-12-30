import http, { type PageResult } from './http'

export interface NotificationEvent {
  code: string
  name: string
  description?: string
  enabled: boolean
  skipSelf: boolean
  titleTemplate: string
  bodyTemplate: string
  placeholders?: string
  leadDays?: number | null
  remindTimes?: number | null
  remindTargets?: string | null
  sortOrder?: number
  updatedAt?: string
}

export interface InAppMessage {
  id: number
  eventCode: string
  title: string
  body: string
  linkPath?: string | null
  workOrderId?: number | null
  read: boolean
  readAt?: string | null
  createdAt: string
}

export interface MailConfig {
  enabled: boolean
  host?: string | null
  port: number
  username?: string | null
  from?: string | null
  starttls: boolean
  passwordSet: boolean
}

export function getMailConfig() {
  return http.get<MailConfig>('/system/mail')
}

export function saveMailConfig(body: Record<string, unknown>) {
  return http.put<MailConfig>('/system/mail', body)
}

export function testMail(to: string) {
  return http.post<{ ok: boolean }>('/system/mail/test', { to })
}

export function listNotificationEvents() {
  return http.get<NotificationEvent[]>('/notification-events')
}

export function updateNotificationEvent(
  code: string,
  body: Partial<Pick<NotificationEvent, 'enabled' | 'skipSelf' | 'titleTemplate' | 'bodyTemplate' | 'leadDays' | 'remindTimes' | 'remindTargets'>>,
) {
  return http.put<NotificationEvent>(`/notification-events/${encodeURIComponent(code)}`, body)
}

export function listNotifications(params: { unreadOnly?: boolean; page?: number; size?: number }) {
  return http.get<PageResult<InAppMessage>>('/notifications', { params })
}

export function previewNotifications() {
  return http.get<InAppMessage[]>('/notifications/preview')
}

export function unreadNotificationCount() {
  return http.get<{ count: number }>('/notifications/unread-count')
}

export function markNotificationRead(id: number) {
  return http.post<InAppMessage>(`/notifications/${id}/read`)
}

export function markAllNotificationsRead() {
  return http.post<{ updated: number }>('/notifications/read-all')
}
