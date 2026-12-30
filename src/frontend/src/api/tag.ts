import http from './http'

export interface VulnTag {
  id: number
  name: string
  color: string
  enabled: boolean
  sortOrder?: number
}

export function listVulnTags(enabledOnly = false) {
  return http.get<VulnTag[]>('/vuln-tags', { params: { enabledOnly } })
}

export function createVulnTag(body: { name: string; color?: string; catalog?: boolean }) {
  return http.post<VulnTag>('/vuln-tags', body)
}

export function updateVulnTag(id: number, body: { name?: string; color?: string; enabled?: boolean }) {
  return http.put<VulnTag>(`/vuln-tags/${id}`, body)
}

export function deleteVulnTag(id: number) {
  return http.delete<{ ok: boolean }>(`/vuln-tags/${id}`)
}
