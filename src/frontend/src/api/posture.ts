import http from './http'

export interface PostureKpis {
  pending: number
  pendingWoW: number
  highOpen: number
  criticalOpen: number
  newCount: number
  closedCount: number
  regulatoryOpen: number
  regulatoryOverdue: number
  workOrderOverdue: number
  workOrderPendingApproval: number
  gateFail: number
}

export interface PostureSystemTop {
  id: number | null
  name: string
  pending: number
  high: number
}

export interface PostureNameRank {
  name: string
  severity: string
  open: number
}

export interface PostureStockTrend {
  labels: string[]
  stock: number[]
  opened: number[]
  closed: number[]
}

export interface PostureHighTrend {
  labels: string[]
  criticalOpen: number[]
  highOpen: number[]
  opened: number[]
  closed: number[]
}

export interface PostureOverview {
  range: string
  from: string
  to: string
  projectId: number | null
  ready?: boolean
  emptyMessage?: string
  computedAtText?: string
  planCron?: string
  kpis: PostureKpis
  systemTop: PostureSystemTop[]
  stockTrend: PostureStockTrend
  highNameRank: PostureNameRank[]
  highTrend: PostureHighTrend
}

export function getPostureOverview(range: string, projectId?: number | null) {
  return http.get<PostureOverview>('/posture/overview', {
    params: {
      range,
      projectId: projectId || undefined,
    },
  })
}
