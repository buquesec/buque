import http from './http'

export interface WorkflowStage {
  code: string
  name: string
  sortOrder: number
  type: string
  allowReassign?: boolean
}

export interface WorkflowTransition {
  from: string
  to: string
  type: string
  trigger: string
  condition?: string
  /** 允许执行该边的 RBAC 角色编码；空 = 不限制 */
  allowedRoleCodes?: string[]
  approvalRequired?: boolean
  /** ANY=或签 ALL=会签 */
  approvalMode?: 'ANY' | 'ALL'
  /** 审批人：指定角色 */
  approverRoleCodes?: string[]
  /** 审批人：指定用户 ID */
  approverUserIds?: number[]
  remarkRequired?: string
  attachmentRequired?: string
}

export interface WorkflowSnapshot {
  stages: WorkflowStage[]
  transitions: WorkflowTransition[]
}

export interface WorkflowSummary {
  id: number
  code: string
  name: string
  description?: string | null
  enabled: boolean
  isDefault: boolean
  allowTransitionAttachment: boolean
  publishedVersionNo?: number | null
  draftVersionNo?: number | null
  draftVersionId?: number | null
  publishedVersionId?: number | null
  stageCount: number
}

export interface WorkflowVersion {
  id: number
  workflowId: number
  versionNo: number
  status: string
  publishedAt?: string | null
  stageCount?: number
  snapshot?: WorkflowSnapshot
}

export interface WorkflowBindingRule {
  id: number
  name: string
  toolTypeCode?: string | null
  orgUnitId?: number | null
  orgUnitName?: string | null
  workflowId: number
  workflowName?: string | null
  priority: number
  enabled: boolean
}

export function listWorkflows() {
  return http.get<WorkflowSummary[]>('/system/workflows')
}

export function createWorkflow(body: Partial<WorkflowSummary> & { code: string; name: string }) {
  return http.post<WorkflowSummary>('/system/workflows', body)
}

export function updateWorkflow(id: number, body: Partial<WorkflowSummary>) {
  return http.put<WorkflowSummary>(`/system/workflows/${id}`, body)
}

export function deleteWorkflow(id: number) {
  return http.delete<{ ok: boolean }>(`/system/workflows/${id}`)
}

export function listWorkflowVersions(workflowId: number) {
  return http.get<WorkflowVersion[]>(`/system/workflows/${workflowId}/versions`)
}

export function getWorkflowDraft(workflowId: number) {
  return http.get<WorkflowVersion>(`/system/workflows/${workflowId}/draft`)
}

export function getWorkflowVersion(workflowId: number, versionId: number) {
  return http.get<WorkflowVersion>(`/system/workflows/${workflowId}/versions/${versionId}`)
}

export function saveWorkflowDraft(workflowId: number, snapshot: WorkflowSnapshot) {
  return http.put<WorkflowVersion>(`/system/workflows/${workflowId}/draft`, { snapshot })
}

export function publishWorkflowVersion(workflowId: number, versionId: number) {
  return http.post<WorkflowVersion>(`/system/workflows/${workflowId}/versions/${versionId}/publish`)
}

export function forkWorkflowDraft(workflowId: number, versionId: number) {
  return http.post<WorkflowVersion>(`/system/workflows/${workflowId}/versions/${versionId}/fork-draft`)
}

export function listWorkflowBindingRules() {
  return http.get<WorkflowBindingRule[]>('/system/workflow-binding-rules')
}

export function createWorkflowBindingRule(body: Partial<WorkflowBindingRule> & { name: string; workflowId: number }) {
  return http.post<WorkflowBindingRule>('/system/workflow-binding-rules', body)
}

export function updateWorkflowBindingRule(id: number, body: Partial<WorkflowBindingRule>) {
  return http.put<WorkflowBindingRule>(`/system/workflow-binding-rules/${id}`, body)
}

export function deleteWorkflowBindingRule(id: number) {
  return http.delete<{ ok: boolean }>(`/system/workflow-binding-rules/${id}`)
}
