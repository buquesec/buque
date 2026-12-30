import http from './http'

export interface RiskSummary {
  systems: number
  projects: number
  modules: number
  total: number
  closed: number
  open: number
  falsePositive: number
  accepted: number
  whitelist: number
  baseline: number
}

export interface RiskGroup {
  key: string
  name: string
  owner?: string
  childCount: number
  closed: number
  open: number
  falsePositive: number
  accepted: number
  whitelist: number
  baseline: number
}

export interface RiskVuln {
  id: number
  title: string
  ref: string
  bucket: 'closed' | 'open' | 'falsePositive' | 'accepted' | 'whitelist' | 'baseline'
  asideLabel?: string
}

export interface RiskQuery {
  lines: string
  view: 'APP' | 'PROJECT'
  projectKey?: string
  systemKey?: string
  moduleKey?: string
  page: number
  size: number
}

export interface RiskResult {
  summary: RiskSummary
  level: 'APP' | 'PROJECT' | 'SYSTEM' | 'MODULE' | 'VULN'
  totalElements: number
  rows: Array<RiskGroup | RiskVuln>
}

export function queryRisk(body: RiskQuery) {
  return http.post<RiskResult>('/vuln-risk/query', body)
}

export function exportRisk(body: RiskQuery & { formats: string[] }) {
  return http.post<import('./report').ExportReport>('/vuln-risk/export', body, { timeout: 180000 })
}
