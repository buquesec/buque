import axios from 'axios'
import { ElMessage } from 'element-plus'
import { useUserStore } from '@/stores/user'

function setJsonUtf8Header(headers: unknown) {
  if (!headers) return
  if (typeof (headers as { set?: Function }).set === 'function') {
    ;(headers as { set: (k: string, v: string) => void }).set(
      'Content-Type',
      'application/json;charset=UTF-8',
    )
    return
  }
  ;(headers as Record<string, string>)['Content-Type'] = 'application/json;charset=UTF-8'
}

const http = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json;charset=UTF-8',
    Accept: 'application/json;charset=UTF-8',
  },
  /**
   * Serialize JSON as explicit UTF-8 bytes.
   * Avoids Windows / proxy / servlet stacks that mis-decode string bodies as Latin-1.
   */
  transformRequest: [
    (data, headers) => {
      if (data === undefined || data === null) return data
      if (typeof FormData !== 'undefined' && data instanceof FormData) {
        return data
      }
      if (typeof Blob !== 'undefined' && data instanceof Blob) {
        return data
      }
      if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        setJsonUtf8Header(headers)
        return data
      }
      const text = typeof data === 'string' ? data : JSON.stringify(data)
      setJsonUtf8Header(headers)
      if (typeof TextEncoder !== 'undefined') {
        return new TextEncoder().encode(text)
      }
      return text
    },
  ],
})

http.interceptors.request.use((config) => {
  const user = useUserStore()
  if (user.token) {
    config.headers.Authorization = `Bearer ${user.token}`
  }
  // Let browser set multipart boundary for FormData
  if (typeof FormData !== 'undefined' && config.data instanceof FormData) {
    delete config.headers['Content-Type']
  } else if (config.data != null && !(config.data instanceof FormData)) {
    setJsonUtf8Header(config.headers)
  }
  return config
})

http.interceptors.response.use(
  (res) => res,
  (err) => {
    const status = err.response?.status
    const data = err.response?.data
    let msg = ''
    if (typeof data === 'string' && data.trim()) {
      msg = data.trim()
    } else if (data && typeof data === 'object') {
      msg = data.message || data.detail || data.title || data.error || ''
    }
    if (!msg) {
      msg = err.message || '请求失败'
    }
    const extra = data && typeof data === 'object' ? (data as Record<string, unknown>) : null
    const error = new Error(msg) as Error & {
      status?: number
      captchaRequired?: boolean
      locked?: boolean
    }
    error.status = status
    error.captchaRequired = Boolean(extra?.captchaRequired)
    error.locked = Boolean(extra?.locked) || status === 429
    const url = String(err.config?.url || '')
    if (status === 401 && !url.includes('/auth/login')) {
      const user = useUserStore()
      const expiredHint =
        typeof msg === 'string' && (msg.includes('超时') || msg.includes('失效') || msg.includes('有效期'))
      if (expiredHint) {
        ElMessage.warning(msg)
      }
      user.clearSession()
      if (location.pathname !== '/login') {
        location.href = `/login?redirect=${encodeURIComponent(location.pathname + location.search)}&reason=timeout`
      }
    }
    if (
      status === 403 &&
      typeof msg === 'string' &&
      msg.includes('请先修改密码') &&
      location.pathname !== '/system/account'
    ) {
      location.href = '/system/account'
    }
    return Promise.reject(error)
  },
)

export default http

export interface PageResult<T> {
  content: T[]
  totalElements: number
  totalPages: number
  number: number
  size: number
  totalKnown?: boolean
  pageMessage?: string
}
