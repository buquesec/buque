import http, { type PageResult } from './http'

export interface VulnBaseline {
  id: number
  name: string
  scopeType: string
  scopeId: number
  scopeName?: string
  status: string
  description?: string
  sourceScanTaskId?: number
  createdBy?: number
  createdByName?: string
  createdAt?: string
  updatedAt?: string
  activeItemCount?: number
}

export interface VulnBaselineItem {
  id: number
  baselineId: number
  vulnerabilityId: number
  planFixAt?: string
  planNote?: string
  itemStatus: string
  joinedAt?: string
  title?: string
  severityLevel?: string
  dispositionStatus?: string
  vendorVulnId?: string
  location?: string
}

export function listBaselines(params: {
  page?: number
  size?: number
  status?: string
  scopeType?: string
  scopeId?: number
  keyword?: string
}) {
  return http.get<PageResult<VulnBaseline>>('/vuln-baselines', { params })
}

export function createBaseline(body: {
  name: string
  scopeType: string
  scopeId: number
  description?: string
  sourceScanTaskId?: number
}) {
  return http.post<VulnBaseline>('/vuln-baselines', body)
}

export function getBaseline(id: number) {
  return http.get<VulnBaseline>(`/vuln-baselines/${id}`)
}

export function updateBaseline(
  id: number,
  body: {
    name?: string
    description?: string
    scopeType?: string
    scopeId?: number
    status?: string
  },
) {
  return http.patch<VulnBaseline>(`/vuln-baselines/${id}`, body)
}

export function deleteBaseline(id: number) {
  return http.delete<{ ok: boolean }>(`/vuln-baselines/${id}`)
}

export function listBaselineItems(id: number, page = 0, size = 20) {
  return http.get<PageResult<VulnBaselineItem>>(`/vuln-baselines/${id}/items`, {
    params: { page, size },
  })
}

export function addBaselineItem(
  baselineId: number,
  body: { vulnerabilityId: number; planFixAt?: string; planNote?: string },
) {
  return http.post<VulnBaselineItem>(`/vuln-baselines/${baselineId}/items`, body)
}

export function addBaselineItemsBatch(
  baselineId: number,
  body: { vulnerabilityIds: number[]; planFixAt?: string; planNote?: string },
) {
  return http.post<{ added: number; skipped: number }>(
    `/vuln-baselines/${baselineId}/items/batch`,
    body,
  )
}

export function updateBaselineItem(
  baselineId: number,
  vulnId: number,
  body: { planFixAt?: string; planNote?: string },
) {
  return http.patch<VulnBaselineItem>(`/vuln-baselines/${baselineId}/items/${vulnId}`, body)
}

export function removeBaselineItem(baselineId: number, vulnId: number) {
  return http.delete(`/vuln-baselines/${baselineId}/items/${vulnId}`)
}
