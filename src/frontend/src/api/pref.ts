import http from './http'

export const VULN_LIST_COLUMNS_PREF = 'vuln.list.columns'
export const REGULATORY_EXPORT_COLUMNS_PREF = 'regulatory.export.columns'

export interface UserPref<T extends Record<string, unknown> = Record<string, unknown>> {
  key: string
  value: T
}

export interface VulnListColumnsPref {
  keys?: string[]
  [key: string]: unknown
}

export function getUserPref<T extends Record<string, unknown> = Record<string, unknown>>(key: string) {
  return http.get<UserPref<T>>(`/me/prefs/${encodeURIComponent(key)}`)
}

export function putUserPref<T extends Record<string, unknown> = Record<string, unknown>>(
  key: string,
  value: T,
) {
  return http.put<UserPref<T>>(`/me/prefs/${encodeURIComponent(key)}`, value)
}

export function deleteUserPref(key: string) {
  return http.delete<{ ok: boolean }>(`/me/prefs/${encodeURIComponent(key)}`)
}
