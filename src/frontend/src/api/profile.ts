import http, { type PageResult } from './http'
import type { Vulnerability } from './vuln'

export interface ProfileShareChild {
  id?: number | null
  type?: string
  name: string
  code?: string | null
  count: number
  pending?: number
  high?: number
  percent: number
}

export interface ProfileShareItem extends ProfileShareChild {
  children?: ProfileShareChild[]
}

export interface ProfileOverview {
  scopeType: string
  scopeId: number
  title: string
  from: string
  to: string
  vulnStats: Record<string, number>
  scanStats?: {
    recentCount?: number
    totalCount?: number
    granularity?: string
    recentFrom?: string
    lastScanAt?: string | null
  }
  share?: ProfileShareItem[]
  assetSummary?: Record<string, unknown>
  baselineScanAt?: string | null
}

export interface ProfileTrends {
  granularity: string
  labels: string[]
  newVuln: number[]
  total: number[]
  pending: number[]
  baseline: number[]
  rangeHint?: string
}

export function getProfileOverview(scopeType: string, scopeId: number, granularity = 'DAY') {
  return http.get<ProfileOverview>(`/security-profiles/${scopeType}/${scopeId}/overview`, {
    params: { granularity },
  })
}

export function getProfileTrends(scopeType: string, scopeId: number, granularity = 'DAY') {
  return http.get<ProfileTrends>(`/security-profiles/${scopeType}/${scopeId}/trends`, {
    params: { granularity },
  })
}

export function getPendingVulns(
  scopeType: string,
  scopeId: number,
  page = 0,
  size = 20,
  filters?: { keyword?: string; severity?: string },
) {
  return http.get<PageResult<Vulnerability>>(`/security-profiles/${scopeType}/${scopeId}/pending-vulns`, {
    params: {
      page,
      size,
      keyword: filters?.keyword || undefined,
      severity: filters?.severity || undefined,
    },
  })
}
