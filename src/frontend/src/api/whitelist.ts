import http, { type PageResult } from './http'

export interface WhitelistMatchVuln {
  id: number
  title?: string
  severityLevel?: string
  dispositionStatus?: string
  vendorVulnId?: string
  cveId?: string
  location?: string
  vulnType?: string
  appSystemId?: number
  appSubsystemId?: number
}

export interface WhitelistAttachment {
  id: number
  fileName: string
  fileSize?: number
  uploadedBy?: number
  uploadedAt?: string
}

export interface VulnWhitelistRule {
  id: number
  ruleNo: string
  title?: string
  scopeType: string
  scopeProjectId?: number
  scopeAppSystemId?: number
  scopeAppSubsystemId?: number
  scopeName?: string
  matchType: string
  matchCve?: string
  matchVendorVulnId?: string
  matchFingerprint?: string
  matchVulnerabilityId?: number
  matchVuln?: WhitelistMatchVuln | null
  expiresAt?: string | null
  reason: string
  attachmentCount?: number
  attachments?: WhitelistAttachment[]
  status: string
  createdAt?: string
  revokedAt?: string
  created?: number
  items?: VulnWhitelistRule[]
}

export function listWhitelist(params: { page?: number; size?: number; status?: string; keyword?: string }) {
  return http.get<PageResult<VulnWhitelistRule>>('/vuln-whitelist', { params })
}

export function getWhitelist(id: number) {
  return http.get<VulnWhitelistRule>(`/vuln-whitelist/${id}`)
}

export function createWhitelist(body: Record<string, unknown>) {
  return http.post<VulnWhitelistRule>('/vuln-whitelist', body)
}

export function whitelistVulnerability(
  vulnId: number,
  body: { expiresAt?: string | null; reason: string },
) {
  return http.post<VulnWhitelistRule>(`/vulnerabilities/${vulnId}/whitelist`, body)
}

export function updateWhitelist(id: number, body: { expiresAt?: string | null; reason?: string }) {
  return http.patch<VulnWhitelistRule>(`/vuln-whitelist/${id}`, body)
}

export function revokeWhitelist(id: number) {
  return http.post<VulnWhitelistRule>(`/vuln-whitelist/${id}/revoke`)
}

export function uploadWhitelistAttachment(ruleId: number, file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<WhitelistAttachment>(`/vuln-whitelist/${ruleId}/attachments`, form)
}

export async function downloadWhitelistAttachment(ruleId: number, file: WhitelistAttachment) {
  const res = await http.get(`/vuln-whitelist/${ruleId}/attachments/${file.id}`, { responseType: 'blob' })
  const blob = new Blob([res.data], { type: 'application/octet-stream' })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = file.fileName || 'file'
  link.click()
  URL.revokeObjectURL(link.href)
}

export function deleteWhitelistAttachment(ruleId: number, attachmentId: number) {
  return http.delete<{ ok: boolean }>(`/vuln-whitelist/${ruleId}/attachments/${attachmentId}`)
}
