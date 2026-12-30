import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { authMe, changePassword, login as apiLogin, logout as apiLogout } from '@/api/auth'
import type { MeResponse, SysUser } from '@/api/system'

export const useUserStore = defineStore('user', () => {
  const token = ref(localStorage.getItem('vuln.token') || '')
  const username = ref(localStorage.getItem('vuln.username') || '')
  const me = ref<MeResponse | null>(null)
  const loading = ref(false)
  const sessionIdleTimeoutMinutes = ref(Number(localStorage.getItem('vuln.sessionIdleMinutes') || 30))
  const sessionMaxLifetimeMinutes = ref(Number(localStorage.getItem('vuln.sessionMaxMinutes') || 480))

  const isLoggedIn = computed(() => !!token.value)
  const displayName = computed(() => me.value?.user.displayName || username.value)
  const roles = computed(() => me.value?.roles || [])
  const roleNames = computed(() => me.value?.roleNames?.filter(Boolean) || [])
  const currentUser = computed<SysUser | null>(() => me.value?.user || null)

  function persist() {
    if (token.value) localStorage.setItem('vuln.token', token.value)
    else localStorage.removeItem('vuln.token')
    if (username.value) localStorage.setItem('vuln.username', username.value)
    else localStorage.removeItem('vuln.username')
    localStorage.setItem('vuln.sessionIdleMinutes', String(sessionIdleTimeoutMinutes.value))
    localStorage.setItem('vuln.sessionMaxMinutes', String(sessionMaxLifetimeMinutes.value))
  }

  function applySessionMeta(data: {
    sessionIdleTimeoutMinutes?: number
    sessionMaxLifetimeMinutes?: number
  }) {
    if (data.sessionIdleTimeoutMinutes && data.sessionIdleTimeoutMinutes > 0) {
      sessionIdleTimeoutMinutes.value = data.sessionIdleTimeoutMinutes
    }
    if (data.sessionMaxLifetimeMinutes && data.sessionMaxLifetimeMinutes > 0) {
      sessionMaxLifetimeMinutes.value = data.sessionMaxLifetimeMinutes
    }
    persist()
  }

  function clearSession() {
    token.value = ''
    username.value = ''
    me.value = null
    persist()
  }

  async function login(name: string, password: string, captcha?: { captchaId?: string; captchaCode?: string }) {
    const { data } = await apiLogin(name, password, captcha)
    token.value = data.token
    username.value = data.username
    applySessionMeta(data)
    persist()
    await loadMe()
    return data
  }

  async function logout() {
    try {
      if (token.value) await apiLogout()
    } catch {
      // ignore
    }
    clearSession()
  }

  async function loadMe() {
    if (!token.value && !username.value) return
    loading.value = true
    try {
      const { data } = await authMe()
      me.value = data as MeResponse
      username.value = data.user?.username || username.value
      applySessionMeta(data as MeResponse)
      persist()
    } finally {
      loading.value = false
    }
  }

  async function updatePassword(oldPassword: string, newPassword: string) {
    await changePassword(oldPassword, newPassword)
  }

  return {
    token,
    username,
    me,
    loading,
    isLoggedIn,
    displayName,
    roles,
    roleNames,
    currentUser,
    sessionIdleTimeoutMinutes,
    sessionMaxLifetimeMinutes,
    login,
    logout,
    loadMe,
    clearSession,
    updatePassword,
  }
})
