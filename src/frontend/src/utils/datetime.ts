/** Format ISO / Date-like values to local `YYYY-MM-DD HH:mm:ss`. */
export function formatDateTime(value?: string | Date | null, empty = '—') {
  if (value == null || value === '') return empty
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

/** Same as formatDateTime but with milliseconds: `YYYY-MM-DD HH:mm:ss.SSS`. */
export function formatDateTimeMs(value?: string | Date | null, empty = '—') {
  if (value == null || value === '') return empty
  const d = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  const pad = (n: number) => String(n).padStart(2, '0')
  const ms = String(d.getMilliseconds()).padStart(3, '0')
  return `${formatDateTime(d)}.${ms}`
}

/** Human-readable duration between two timestamps (e.g. `146ms`, `1.2s`). */
export function durationLabel(
  start?: string | Date | null,
  end?: string | Date | null,
  empty = '—',
) {
  if (start == null || end == null || start === '' || end === '') return empty
  const a = start instanceof Date ? start : new Date(start)
  const b = end instanceof Date ? end : new Date(end)
  if (Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return empty
  const ms = Math.max(0, b.getTime() - a.getTime())
  if (ms < 1000) return `${ms}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`
  const sec = Math.round(ms / 1000)
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return `${m}m${String(s).padStart(2, '0')}s`
}
