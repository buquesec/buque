/** Backend stores English codes; UI shows Chinese labels. */
export const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: '严重' },
  { value: 'HIGH', label: '高危' },
  { value: 'MEDIUM', label: '中危' },
  { value: 'LOW', label: '低危' },
] as const

const LABEL_MAP: Record<string, string> = Object.fromEntries(
  SEVERITY_OPTIONS.map((o) => [o.value, o.label]),
)

export function severityLabel(code?: string | null) {
  if (!code) return '-'
  const v = code.toUpperCase()
  if (LABEL_MAP[v]) return LABEL_MAP[v]
  // 兼容历史中文落库
  if (code === '严重' || code === '超危') return '严重'
  if (code === '高危' || code === '高') return '高危'
  if (code === '中危' || code === '中') return '中危'
  if (code === '低危' || code === '低') return '低危'
  return code
}

export function severityTagType(level?: string | null) {
  const v = (level || '').toUpperCase()
  if (v === 'CRITICAL' || v === 'HIGH') return 'danger'
  if (v === 'MEDIUM') return 'warning'
  return 'info'
}
