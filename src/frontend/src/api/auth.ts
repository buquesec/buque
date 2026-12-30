import http from './http'

export interface LoginResult {
  token: string
  username: string
  displayName: string
  userId: number
  defaultPasswordHint?: string
  sessionIdleTimeoutMinutes?: number
  sessionMaxLifetimeMinutes?: number
  sessionExpiresAt?: string
  mustChangePassword?: boolean
}

export function login(
  username: string,
  password: string,
  captcha?: { captchaId?: string; captchaCode?: string },
) {
  return http.post<LoginResult>('/auth/login', {
    username,
    password,
    captchaId: captcha?.captchaId || undefined,
    captchaCode: captcha?.captchaCode || undefined,
  })
}

export interface CaptchaResult {
  required: boolean
  locked: boolean
  lockSecondsRemaining: number
  captchaId: string
  imageBase64: string
}

export function fetchCaptcha(username?: string) {
  return http.get<CaptchaResult>('/auth/captcha', { params: { username: username || undefined } })
}

export function logout() {
  return http.post('/auth/logout')
}

export function changePassword(oldPassword: string, newPassword: string) {
  return http.post('/auth/change-password', { oldPassword, newPassword })
}

export function authMe() {
  return http.get('/auth/me')
}
