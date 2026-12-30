import http, { type PageResult } from './http'

export interface Vulnerability {
  id: number
  vulnNo?: string
  title: string
  severityLevel: string
  dispositionStatus: string
  falsePositiveMark?: boolean
  riskAcceptedMark?: boolean
  inBaseline?: boolean
  whitelisted?: boolean
  whitelistRuleId?: number
  whitelistExpiresAt?: string
  regulatory?: boolean
  regulatorySource?: string
  cveId?: string
  epssScore?: number
  vptScore?: number
  vptLevel?: string
  slaDueAt?: string
  slaDueOriginal?: string
  slaOnHold?: boolean
  vptFactors?: { code: string; label: string; input: string; points: number }[]
  vptCalculatedAt?: string
  cnvdId?: string
  cnnvdId?: string
  vendorVulnId?: string
  fingerprint?: string
  vulnType?: string
  location?: string
  toolInstanceId?: string
  externalId?: string
  tags?: { id: number; name: string; color: string }[]
  projectAssetId?: number
  appSystemId?: number
  appSubsystemId?: number
  projectName?: string
  appSystemName?: string
  appSubsystemName?: string
  sourceRepoUrl?: string
  sourceRepoBranch?: string
  scanRepoUrl?: string
  scanRepoBranch?: string
  orgUnitId?: number
  orgUnitCode?: string
  orgUnitName?: string
  sourceTypeId?: number
  sourceTypeCode?: string
  scaVuln?: boolean
  customFields?: Record<string, unknown>
  description?: string
  impact?: string
  remediation?: string
  evidence?: string
  referencesText?: string
  cweId?: string
  cvssScore?: number
  cvssVector?: string
  affectedComponent?: string
  protocol?: string
  requestMethod?: string
  port?: number
  discoveredAt?: string
  createdAt?: string
  updatedAt?: string
  closedAt?: string
  ghsaId?: string
  osvId?: string
  publishedAt?: string
  vulnIntelStatus?: string
  componentName?: string
  affectedVersionRange?: string
  fixedVersion?: string
  cpe?: string
  dependencyScope?: string
  attackVector?: string
}

export interface VulnListQuery {
  page?: number
  size?: number
  severity?: string
  dispositionStatus?: string
  keyword?: string
  /** yyyy-MM-dd */
  updatedFrom?: string
  /** yyyy-MM-dd */
  updatedTo?: string
  appSystemId?: number
  appSubsystemId?: number
  toolInstanceId?: string
  /** 是否在安全基线中 */
  inBaseline?: boolean
  /** 是否有效加白 */
  whitelisted?: boolean
  /** 是否监管漏洞 */
  regulatory?: boolean
  /** 监管来源类型 */
  regulatorySource?: string
  /** 排除基线/白名单豁免项；PENDING 默认 true */
  excludeTrackExempted?: boolean
  /** JSON array of { field, op, value }. Present means use the condition query. */
  conditions?: string
}

export interface VulnCreatePayload {
  title: string
  severityLevel: string
  vendorVulnId?: string
  cveId?: string
  vulnType?: string
  location?: string
  projectAssetId?: number
  appSystemId?: number
  appSubsystemId?: number
  description?: string
  impact?: string
  remediation?: string
  evidence?: string
  referencesText?: string
  cweId?: string
  cvssScore?: number
  cvssVector?: string
  affectedComponent?: string
  protocol?: string
  requestMethod?: string
  port?: number
  ghsaId?: string
  osvId?: string
  publishedAt?: string
  vulnIntelStatus?: string
  componentName?: string
  affectedVersionRange?: string
  fixedVersion?: string
  cpe?: string
  dependencyScope?: string
  attackVector?: string
  sourceTypeId?: number
  customFields?: Record<string, unknown>
}

export interface VulnFieldDef {
  id?: number
  fieldKey: string
  label: string
  fieldType: 'TEXT' | 'TEXTAREA' | 'NUMBER' | 'ENUM' | 'URL'
  options?: string[]
  appliesTo: string[]
  required?: boolean
  listVisible?: boolean
  filterable?: boolean
  enabled?: boolean
  builtin?: boolean
  sortOrder?: number
  description?: string
}

export function listVulnFields(sourceType?: string) {
  return http.get<VulnFieldDef[]>('/vuln-fields', {
    params: sourceType ? { sourceType } : undefined,
  })
}

export interface VulnDispositionPayload {
  dispositionStatus: string
  remark?: string
  markFalsePositive?: boolean
  markRiskAccepted?: boolean
  forceClose?: boolean
}

export interface VulnDispositionHistory {
  id: number
  vulnId: number
  fromStatus?: string
  toStatus: string
  actionCode: string
  actionTitle: string
  remark?: string
  falsePositiveMark: boolean
  riskAcceptedMark: boolean
  workflowId?: number
  workflowVersionId?: number
  workflowStageCode?: string
  operatorId?: number
  operatorUsername?: string
  createdAt: string
}

export interface WorkflowStageProgress {
  code: string
  name: string
  type: string
  current: boolean
  reached: boolean
  isMark?: boolean
}

export interface VulnWorkflowProgress {
  workflowId?: number
  workflowName?: string
  versionNo?: number
  workflowVersionId?: number
  dispositionStatus: string
  falsePositiveMark: boolean
  riskAcceptedMark: boolean
  currentStageCode: string
  stages: WorkflowStageProgress[]
}

export function listVulnerabilities(query: VulnListQuery = {}) {
  return http.get<PageResult<Vulnerability>>('/vulnerabilities', { params: query })
}

export function getVulnerability(id: number, opts: { enrich?: boolean } = {}) {
  return http.get<Vulnerability>(`/vulnerabilities/${id}`, {
    params: opts.enrich === false ? { enrich: false } : undefined,
  })
}

export interface VulnOpLog {
  id: number
  category: string
  level: string
  action: string
  title: string
  detail?: string
  success: boolean
  operatorId?: number
  operatorUsername?: string
  clientIp?: string
  createdAt: string
}

export function listVulnerabilityOpLogs(id: number, params: { page?: number; size?: number } = {}) {
  return http.get<PageResult<VulnOpLog>>(`/vulnerabilities/${id}/op-logs`, { params })
}

export function listDispositionHistory(id: number) {
  return http.get<VulnDispositionHistory[]>(`/vulnerabilities/${id}/disposition-history`)
}

export function getWorkflowProgress(id: number) {
  return http.get<VulnWorkflowProgress>(`/vulnerabilities/${id}/workflow-progress`)
}

export function createVulnerability(body: VulnCreatePayload) {
  return http.post<Vulnerability>('/vulnerabilities', body)
}

export type VulnUpdatePayload = VulnCreatePayload

export function updateVulnerability(id: number, body: VulnUpdatePayload & { tagIds?: number[] }) {
  return http.put<Vulnerability>(`/vulnerabilities/${id}`, body)
}

export function updateDisposition(id: number, body: VulnDispositionPayload | string) {
  const payload: VulnDispositionPayload =
    typeof body === 'string' ? { dispositionStatus: body } : body
  return http.patch<Vulnerability>(`/vulnerabilities/${id}/disposition`, payload)
}

export function deleteVulnerability(id: number, remark?: string) {
  return http.delete<{ id: number; deleted: boolean }>(`/vulnerabilities/${id}`, {
    params: remark ? { remark } : undefined,
  })
}

export function batchDisposition(ids: number[], dispositionStatus: string) {
  return http.post<{ updated: number; skipped: number }>('/vulnerabilities/batch-disposition', {
    ids,
    dispositionStatus,
  })
}

export interface RemReportFilter {
  keyword?: string
  severity?: string
  dispositionStatus?: string
  updatedFrom?: string
  updatedTo?: string
  appSystemId?: number
  appSubsystemId?: number
  toolInstanceId?: string
}

export interface RemReportLaunchPayload {
  mode: 'SELECTION' | 'FILTER'
  ids?: number[]
  filter?: RemReportFilter
  remark?: string
  title?: string
}

export interface RemReportEligibleItem {
  vulnId: number
  title: string
  severityLevel?: string
  vendorVulnId?: string
  location?: string
  dispositionStatus?: string
}

export interface RemReportPreview {
  mode: string
  appSystemId?: number
  appSubsystemId?: number
  appSystemName?: string
  appSystemCode?: string
  appSubsystemName?: string
  appSubsystemCode?: string
  systemType?: string
  certLevel?: string
  internetFacing?: boolean
  bizDeptName?: string
  devDeptName?: string
  systemOwnerName?: string
  subsystemOwnerName?: string
  suggestedTitle?: string
  nextStageCode?: string
  nextStageName?: string
  nextHandlerId?: number
  nextHandlerName?: string
  nextHandlerSource?: string
  workflowName?: string
  bindingRuleName?: string
  workflowMatchSource?: string
  eligibleItems?: RemReportEligibleItem[]
  totalCount: number
  eligibleCount: number
  skippedCount: number
  maxSync: number
  skipSamples: Array<{ vulnId: number; title: string; reason: string }>
  reportId?: number
  reportNo?: string
  successCount?: number
  workOrderId?: number
  ticketNo?: string
  assigneeId?: number
  assigneeName?: string
  title?: string
}

export interface RemReportDetail extends RemReportPreview {
  id: number
  reportNo: string
  title: string
  status: string
  launchMode: string
  remark?: string
  createdAt: string
  assigneeName?: string
  workOrderId?: number
  ticketNo?: string
  items: Array<{
    id: number
    vulnId: number
    itemStatus: string
    skipReason?: string
    workOrderId?: number
    title?: string
    severityLevel?: string
    dispositionStatus?: string
    vendorVulnId?: string
  }>
}

export function previewBatchWorkOrderLaunch(body: RemReportLaunchPayload) {
  return http.post<RemReportPreview>('/work-orders/batch-launch/preview', body)
}

export function launchBatchWorkOrder(body: RemReportLaunchPayload) {
  return http.post<RemReportPreview>('/work-orders/batch-launch', body)
}

/** @deprecated use previewBatchWorkOrderLaunch */
export function previewRemediationReport(body: RemReportLaunchPayload) {
  return previewBatchWorkOrderLaunch(body)
}

/** @deprecated use launchBatchWorkOrder */
export function launchRemediationReport(body: RemReportLaunchPayload) {
  return launchBatchWorkOrder(body)
}

export function getRemediationReport(id: number) {
  return http.get<RemReportDetail>(`/vulnerabilities/remediation-reports/${id}`)
}

export function listRemediationReports(params: { page?: number; size?: number; appSubsystemId?: number } = {}) {
  return http.get<PageResult<RemReportDetail>>('/vulnerabilities/remediation-reports', { params })
}

export interface ExcelImportResult {
  success: number
  skipped: number
  failed: number
  errors: string[]
}

async function downloadBlob(url: string, filename: string) {
  const res = await http.get(url, { responseType: 'blob' })
  const blob = new Blob([res.data], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  URL.revokeObjectURL(link.href)
}

export function downloadVulnImportTemplate() {
  return downloadBlob('/vulnerabilities/import-template', '漏洞导入模板.xlsx')
}

export function importVulnerabilitiesExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/vulnerabilities/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function recalculateVpt(body: { scope: 'SYSTEM' | 'TASK' | 'VULN' | 'ALL'; id?: number; code?: string }) {
  return http.post<{ runId: number; status: string; scope: string; scopeId?: number }>('/vpt/recalculate', body)
}

export function uploadEpss(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<{ updated: number; message: string }>('/vpt/feeds/epss', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 180000,
  })
}

export function uploadKev(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<{ updated: number; message: string }>('/vpt/feeds/kev', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 180000,
  })
}

export function importEpssUrl(url: string) {
  return http.post<{ updated: number; message: string }>('/vpt/feeds/epss/url', { url }, { timeout: 180000 })
}

export function importKevUrl(url: string) {
  return http.post<{ updated: number; message: string }>('/vpt/feeds/kev/url', { url }, { timeout: 180000 })
}
