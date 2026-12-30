/** 人员展示：姓名（登录名） */
export function formatUserLabel(user: {
  displayName?: string | null
  username?: string | null
} | null | undefined): string {
  if (!user) return ''
  const name = (user.displayName || '').trim()
  const login = (user.username || '').trim()
  if (name && login) return `${name}（${login}）`
  return name || login || ''
}
