import http, { type PageResult } from './http'

export interface CodeLabel {
  value: string
  label: string
}

export interface RegulatoryVuln {
  id: number
  regNo: string
  title: string
  cveId?: string
  cnvdId?: string
  cnnvdId?: string
  vendorVulnId?: string
  agency: string
  agencyLabel?: string
  sourceType: string
  sourceTypeLabel?: string
  docNo?: string
  noticeName?: string
  issuedAt?: string
  severity?: string
  severityLabel?: string
  vulnType?: string
  affectedComponent?: string
  affectedVersionRange?: string
  investigateDeadline?: string
  fixDeadline?: string
  applyYear?: number
  batchLabel?: string
  investigateScope?: string
  remediationReq?: string
  referenceUrl?: string
  status: string
  statusLabel?: string
  createdBy?: number
  createdByName?: string
  createdAt?: string
  updatedAt?: string
  hitCount?: number
}

export interface RegulatoryHit {
  id: number
  regulatoryId: number
  vulnerabilityId: number
  matchType: string
  matchTypeLabel?: string
  createdBy?: number
  createdByName?: string
  createdAt?: string
  regNo?: string
  title?: string
  agency?: string
  agencyLabel?: string
  sourceType?: string
  sourceTypeLabel?: string
  docNo?: string
  noticeName?: string
  issuedAt?: string
  investigateDeadline?: string
  fixDeadline?: string
  severity?: string
  severityLabel?: string
  status?: string
  statusLabel?: string
  vulnTitle?: string
  vulnSeverity?: string
  dispositionStatus?: string
  cveId?: string
  vendorVulnId?: string
  location?: string
  deleted?: boolean
}

export interface RegulatoryOptions {
  agencies: CodeLabel[]
  sourceTypes: CodeLabel[]
  severities: CodeLabel[]
  statuses: CodeLabel[]
}

export interface RegulatoryListQuery {
  page?: number
  size?: number
  keyword?: string
  agency?: string
  sourceType?: string
  severity?: string
  status?: string
  applyYear?: number
  batchLabel?: string
  issuedFrom?: string
  issuedTo?: string
}

export function listRegulatoryVulns(params: RegulatoryListQuery) {
  return http.get<PageResult<RegulatoryVuln>>('/regulatory-vulns', { params })
}

export function getRegulatoryOptions() {
  return http.get<RegulatoryOptions>('/regulatory-vulns/options')
}

export function getRegulatoryVuln(id: number) {
  return http.get<RegulatoryVuln>(`/regulatory-vulns/${id}`)
}

export function createRegulatoryVuln(body: Record<string, unknown>) {
  return http.post<RegulatoryVuln>('/regulatory-vulns', body)
}

export function createRegulatoryVulnsBatch(items: Record<string, unknown>[]) {
  return http.post<{
    success: number
    skipped: number
    failed: number
    errors: string[]
    created: RegulatoryVuln[]
  }>('/regulatory-vulns/batch', { items })
}

export function updateRegulatoryVuln(id: number, body: Record<string, unknown>) {
  return http.patch<RegulatoryVuln>(`/regulatory-vulns/${id}`, body)
}

export function deleteRegulatoryVuln(id: number) {
  return http.delete<{ ok: boolean }>(`/regulatory-vulns/${id}`)
}

export function matchRegulatoryVuln(id: number) {
  return http.post<{ added: number; removed: number; hitCount: number }>(`/regulatory-vulns/${id}/match`)
}

export function listRegulatoryHits(id: number, page = 0, size = 20) {
  return http.get<PageResult<RegulatoryHit>>(`/regulatory-vulns/${id}/hits`, {
    params: { page, size },
  })
}

export function addRegulatoryHit(id: number, vulnerabilityId: number) {
  return http.post<RegulatoryHit>(`/regulatory-vulns/${id}/hits`, { vulnerabilityId })
}

export function removeRegulatoryHit(id: number, vulnId: number) {
  return http.delete<{ ok: boolean }>(`/regulatory-vulns/${id}/hits/${vulnId}`)
}

export function listRegulatoryHitsByVuln(vulnId: number) {
  return http.get<RegulatoryHit[]>(`/regulatory-vulns/by-vulnerability/${vulnId}`)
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

export function downloadRegulatoryImportTemplate() {
  return downloadBlob('/regulatory-vulns/import-template', '监管漏洞导入模板.xlsx')
}

export function importRegulatoryVulnsExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/regulatory-vulns/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}
