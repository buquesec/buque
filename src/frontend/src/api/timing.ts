import http from './http'

export interface TimingStage {
  name: string
  openCount: number
  medianHours: number | null
  avgHours: number | null
  slowTicketNo?: string
  slowWorkOrderId?: number
  slowHours?: number | null
}

export interface TimingTicket {
  workOrderId: number
  ticketNo: string
  title: string
  stageName: string
  hours: number | null
  assigneeName?: string
  systemName?: string
}

export interface TimingSlice {
  name: string
  systemName?: string
  openCount?: number
  idleCount?: number
  closed?: number
  discoverToCloseMedianHours?: number | null
  currentDwellMedianHours?: number | null
  openToStartMedianHours?: number | null
  startToCloseMedianHours?: number | null
  longestHours?: number | null
  longestStage?: string
  workOrderId?: number
  ticketNo?: string
}

export interface TimingScreen {
  rangeDays: number
  generatedAt?: string
  notOpened: number
  notOpenedMedianHours: number | null
  openedIdle: number
  handling: number
  closed: number
  discoverToOpenMedianHours: number | null
  openToStartMedianHours: number | null
  startToCloseMedianHours: number | null
  discoverToCloseMedianHours: number | null
  stages: TimingStage[]
  slowTickets: TimingTicket[]
  systems?: TimingSlice[]
  modules?: TimingSlice[]
  priorities?: TimingSlice[]
  assignees?: TimingSlice[]
  trends?: TimingSlice[]
}

export function getTimingScreen(range: string) {
  return http.get<TimingScreen>('/work-orders/timing', { params: { range } })
}
