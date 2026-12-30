/** 标签底色用配置色，字色按亮度取深色或白色，保证能看清。 */
export function tagChipStyle(color: string) {
  const hex = (color || '#1B3A5F').replace('#', '')
  const r = Number.parseInt(hex.slice(0, 2), 16)
  const g = Number.parseInt(hex.slice(2, 4), 16)
  const b = Number.parseInt(hex.slice(4, 6), 16)
  const safe = [r, g, b].every((n) => Number.isFinite(n))
  const luminance = safe ? (0.299 * r + 0.587 * g + 0.114 * b) / 255 : 0
  const text = luminance > 0.62 ? '#1F2A37' : '#FFFFFF'
  const bg = safe ? `#${hex.slice(0, 6)}` : '#1B3A5F'
  return {
    backgroundColor: bg,
    borderColor: bg,
    color: text,
  }
}
