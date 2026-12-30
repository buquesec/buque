import http from './http'

export interface ExportReport {
  id: number
  reportNo: string
  reportType: 'VULN_LIST' | 'WORK_ORDER' | 'SCAN_TASK' | 'REGULATORY' | string
  reportTypeLabel?: string
  title: string
  status: string
  itemCount: number
  sourceMode?: string
  sourceId?: number
  sourceRef?: string
  downloadName?: string
  createdBy?: number
  createdByName?: string
  createdAt?: string
}

export function listExportReports(params: {
  reportType?: string
  keyword?: string
  createdBy?: number
  createdFrom?: string
  createdTo?: string
  page?: number
  size?: number
}) {
  return http.get<{ content: ExportReport[]; totalElements: number }>(
    '/reports',
    { params, timeout: 60000 },
  )
}

export function createVulnListReport(body: {
  mode: 'SELECTION' | 'FILTER'
  ids?: number[]
  filters?: Record<string, unknown>
  title?: string
  formats?: string[]
}) {
  return http.post<ExportReport>('/reports/vuln-list', body, { timeout: 180000 })
}

export function createRegulatoryReport(body: {
  mode: 'SELECTION' | 'FILTER'
  ids?: number[]
  filters?: Record<string, unknown>
  title?: string
  catalogKeys?: string[]
  hitKeys?: string[]
  formats?: string[]
}) {
  return http.post<ExportReport>('/reports/regulatory', body, { timeout: 180000 })
}

export function createScanTaskReport(taskId: number, formats?: string[]) {
  return http.post<ExportReport>(
    `/reports/scan-tasks/${taskId}`,
    { formats: formats?.length ? formats : ['xlsx'] },
    { timeout: 180000 },
  )
}

export async function downloadExportReport(id: number, filename?: string) {
  const res = await http.get(`/reports/${id}/download`, { responseType: 'blob', timeout: 180000 })
  const name = withDownloadTimestamp(filename || `report-${id}.xlsx`)
  const blob = new Blob([res.data], { type: mimeFor(name) })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = name
  link.click()
  URL.revokeObjectURL(link.href)
}

function mimeFor(filename: string) {
  const ext = filename.toLowerCase().split('.').pop()
  switch (ext) {
    case 'docx':
      return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    case 'pdf':
      return 'application/pdf'
    case 'md':
      return 'text/markdown'
    case 'zip':
      return 'application/zip'
    default:
      return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  }
}

function fileTimestamp() {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  const ms = String(d.getMilliseconds()).padStart(3, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${ms}`
}

function withDownloadTimestamp(filename: string) {
  const raw = filename.trim() || 'report.xlsx'
  const match = raw.match(/^(.*)(\.(?:xlsx|docx|pdf|md|zip))$/i)
  const ext = (match?.[2] || '.xlsx').toLowerCase()
  const base = (match?.[1] || raw).trim() || 'report'
  if (/-\d{8}-\d{6}(-\d{3})?$/.test(base)) {
    return base + ext
  }
  return `${base}-${fileTimestamp()}${ext}`
}
