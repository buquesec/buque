import http from './http'

export interface VulnCampaign {
  id: number
  name: string
  groupType: 'CVE' | 'CNVD' | 'CNNVD' | 'COMPONENT'
  groupKey: string
  keys?: string[]
  componentName?: string
  fixedVersion?: string
  deadline: string
  description?: string
  includeWhitelisted: boolean
  status: 'OPEN' | 'CLOSED'
  createdAt?: string
  total: number
  openCount: number
  closedCount: number
  overdueCount: number
  createdWorkOrders?: number
  items?: VulnCampaignItem[]
}

export interface VulnCampaignItem {
  vulnerabilityId: number
  title?: string
  dispositionStatus?: string
  appSystemName?: string
  subsystemName?: string
  workOrderId?: number
  ticketNo?: string
  assigneeName?: string
  closed: boolean
  overdue: boolean
}

export interface CampaignPreview {
  total: number
  willCreateWorkOrder: number
  alreadyHasWorkOrder: number
  skippedInOtherCampaign: number
  keyCount?: number
  regWithoutHits?: number
  samples: string[]
}

export interface CampaignQuery {
  groupType: string
  groupKey?: string
  groupKeys?: string[]
  componentName?: string
  fixedVersion?: string
  deadline?: string
  name?: string
  description?: string
  includeWhitelisted?: boolean
}

export function listCampaigns(page = 0, size = 20) {
  return http.get<{ content: VulnCampaign[]; totalElements: number }>('/vuln-campaigns', {
    params: { page, size },
  })
}

export interface CampaignSummary {
  campaigns: number
  open: number
  closed: number
  vulnTotal: number
  vulnClosed: number
  progressPercent: number
}

export function campaignSummary() {
  return http.get<CampaignSummary>('/vuln-campaigns/summary')
}

export function previewCampaign(body: CampaignQuery) {
  return http.post<CampaignPreview>('/vuln-campaigns/preview', body)
}

export function createCampaign(body: CampaignQuery) {
  return http.post<VulnCampaign>('/vuln-campaigns', body)
}

export function getCampaign(id: number) {
  return http.get<VulnCampaign>(`/vuln-campaigns/${id}`)
}

export function closeCampaign(id: number) {
  return http.post<VulnCampaign>(`/vuln-campaigns/${id}/close`)
}

export function addCampaignVulns(id: number, vulnerabilityIds: number[]) {
  return http.post<VulnCampaign & { added?: number }>(`/vuln-campaigns/${id}/items`, { vulnerabilityIds })
}

export function removeCampaignVuln(id: number, vulnerabilityId: number) {
  return http.delete<VulnCampaign>(`/vuln-campaigns/${id}/items/${vulnerabilityId}`)
}
