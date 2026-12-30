import http, { type PageResult } from './http'

export interface WorkOrderItemChangePreview {
  currentCount: number
  follow: number
  defer: number
  closeNow: number
  afterCount: number
  willSplit: boolean
  countChanged: boolean
  summary: string
}

export interface WorkOrderSummary {
  id: number
  ticketNo: string
  title: string
  vulnerabilityId: number
  remediationReportId?: number
  currentStageCode: string
  currentStageName?: string
  dispositionStatus: string
  assigneeId?: number
  assigneeName?: string
  status: string
  launchType?: string
  pendingApprovalId?: number
  todoType?: string
  itemCount?: number
  itemChangePreview?: WorkOrderItemChangePreview
  pendingSplitHint?: string
  suspendExtendedDays?: number
  suspended?: boolean
  suspendRemark?: string
  resumePlan?: string
  resumeDueOn?: string
  canSuspend?: boolean
  canResume?: boolean
  canCountersign?: boolean
}

export interface WorkOrderItemRow {
  id?: number
  vulnerabilityId: number
  title?: string
  severityLevel?: string
  dispositionStatus?: string
  vendorVulnId?: string
  active?: boolean
  outcome?: string
  splitToWorkOrderId?: number
  splitToTicketNo?: string
}

export type WorkOrderItemOutcome = {
  itemId: number
  outcome: string
}

export interface WorkOrderTransition {
  from: string
  to: string
  toName?: string
  type?: string
  approvalRequired?: boolean
  remarkRequired?: string
  attachmentRequired?: string
}

export interface WorkOrderAttachment {
  id: number
  fileName: string
  fileSize: number
  contentType?: string
  stageCode?: string
  stageName?: string
  uploadedBy?: number
  uploadedByName?: string
  uploadedAt?: string
}

export interface WorkOrderFlowStage {
  code: string
  name: string
  type?: string
  current?: boolean
  reached?: boolean
}

export interface WorkOrderNextAction {
  to?: string
  toName?: string
  type?: string
  approvalRequired?: boolean
  pending?: boolean
  trigger?: string
  triggerLabel?: string
  attachmentRequired?: string
  handlerText?: string
  handlerNames?: string[]
  allowedRoleNames?: string[]
  itemChange?: WorkOrderItemChangePreview
}

export interface WorkOrderHandlerLog {
  id: number
  eventType: string
  eventTypeLabel?: string
  actorId?: number
  actorName?: string
  fromAssigneeId?: number
  fromAssigneeName?: string
  toAssigneeId?: number
  toAssigneeName?: string
  fromStage?: string
  toStage?: string
  remark?: string
  createdAt?: string
}

export interface WorkOrderDetail extends WorkOrderSummary {
  workflowId?: number
  workflowVersionId?: number
  workflowName?: string
  workflowVersionNo?: number
  createdByName?: string
  closedAt?: string
  availableTransitions: WorkOrderTransition[]
  flowStages?: WorkOrderFlowStage[]
  nextActions?: WorkOrderNextAction[]
  canReassign?: boolean
  canApprove?: boolean
  pendingApproval?: {
    id: number
    fromStage: string
    toStage: string
    status: string
    approvalMode?: string
    remark?: string
    approverNames?: string[]
    approverUserIds?: number[]
    countersignNames?: string[]
    itemChange?: WorkOrderItemChangePreview
    changeSummary?: string
  } | boolean
  approvals?: Array<{
    id: number
    fromStage: string
    toStage: string
    status: string
    remark?: string
    decisionRemark?: string
    createdAt?: string
    decidedAt?: string
    decidedByName?: string
  }>
  items?: WorkOrderItemRow[]
  canEditItems?: boolean
  splitFromWorkOrderId?: number
  splitFromTicketNo?: string
  splitToWorkOrderId?: number
  splitToTicketNo?: string
  handlerLogs?: WorkOrderHandlerLog[]
  processHandlers?: Array<{ userId: number; displayName?: string }>
  currentHandlerId?: number
  currentHandlerName?: string
  allowTransitionAttachment?: boolean
  canUploadAttachment?: boolean
  attachments?: WorkOrderAttachment[]
  vulnTitle?: string
  severityLevel?: string
  message?: string
}

export function listWorkOrderTodos(params: { view?: string; page?: number; size?: number } = {}) {
  return http.get<PageResult<WorkOrderSummary>>('/work-orders/todos', { params })
}

export function getWorkOrder(id: number) {
  return http.get<WorkOrderDetail>(`/work-orders/${id}`)
}

export function getWorkOrderByVuln(vulnId: number) {
  return http.get<WorkOrderDetail>(`/vulnerabilities/${vulnId}/work-order`)
}

export function transitionWorkOrder(
  id: number,
  body: { toStage: string; remark?: string; itemOutcomes?: WorkOrderItemOutcome[] },
) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/transition`, body)
}

export function applyWorkOrderItemOutcomes(
  id: number,
  body: { items: WorkOrderItemOutcome[]; remark?: string },
) {
  return http.put<WorkOrderDetail>(`/work-orders/${id}/item-outcomes`, body)
}

export function reassignWorkOrder(id: number, body: { assigneeId: number; remark?: string }) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/reassign`, body)
}

export function suspendWorkOrder(id: number, body: { remark: string; resumePlan: 'DATE' | 'TBD'; resumeDueOn?: string }) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/suspend`, body)
}

export function resumeWorkOrder(id: number) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/resume`, {})
}

export function countersignWorkOrder(
  id: number,
  body: { remark: string; userIds: number[]; toStage?: string },
) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/countersign`, body)
}

export function approveWorkOrder(id: number, body?: { remark?: string }) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/approve`, body || {})
}

export function rejectWorkOrder(id: number, body?: { remark?: string }) {
  return http.post<WorkOrderDetail>(`/work-orders/${id}/reject`, body || {})
}

async function downloadBlob(url: string, filename: string, mime?: string) {
  const res = await http.get(url, { responseType: 'blob' })
  const blob = new Blob([res.data], {
    type: mime || (res.headers['content-type'] as string) || 'application/octet-stream',
  })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  URL.revokeObjectURL(link.href)
}

/** 下载工单漏洞整改清单（xlsx：发起时固化） */
export function downloadWorkOrderVulnReport(id: number, ticketNo?: string) {
  const ts = fileTimestamp()
  const name = ticketNo
    ? `漏洞整改清单-${ticketNo}-${ts}.xlsx`
    : `漏洞整改清单-${id}-${ts}.xlsx`
  return downloadBlob(`/work-orders/${id}/remediation-checklist.xlsx`, name)
}

function fileTimestamp() {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  const ms = String(d.getMilliseconds()).padStart(3, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${ms}`
}

export function uploadWorkOrderAttachment(id: number, file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<WorkOrderAttachment>(`/work-orders/${id}/attachments`, form)
}

export function downloadWorkOrderAttachment(woId: number, attachmentId: number, fileName: string) {
  return downloadBlob(`/work-orders/${woId}/attachments/${attachmentId}`, fileName)
}

export function deleteWorkOrderAttachment(woId: number, attachmentId: number) {
  return http.delete<{ ok: boolean }>(`/work-orders/${woId}/attachments/${attachmentId}`)
}
