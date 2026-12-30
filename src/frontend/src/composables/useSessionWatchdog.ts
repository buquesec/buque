import { onMounted, onUnmounted, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { useRouter } from 'vue-router'
import { useUserStore } from '@/stores/user'

const ACTIVITY_EVENTS = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'click'] as const

/**
 * 前端空闲超时守卫：与后端 session-idle-timeout 对齐，超时强制退出。
 */
export function useSessionWatchdog() {
  const user = useUserStore()
  const router = useRouter()

  let idleTimer: ReturnType<typeof setTimeout> | null = null
  let warnTimer: ReturnType<typeof setTimeout> | null = null
  let warned = false

  function idleMs() {
    const minutes = user.sessionIdleTimeoutMinutes || 30
    return Math.max(1, minutes) * 60 * 1000
  }

  function clearTimers() {
    if (idleTimer) clearTimeout(idleTimer)
    if (warnTimer) clearTimeout(warnTimer)
    idleTimer = null
    warnTimer = null
  }

  async function forceLogout(reason: string) {
    clearTimers()
    if (!user.token) return
    ElMessage.warning(reason)
    try {
      await user.logout()
    } catch {
      user.clearSession()
    }
    if (router.currentRoute.value.path !== '/login') {
      await router.replace({
        path: '/login',
        query: { redirect: router.currentRoute.value.fullPath, reason: 'timeout' },
      })
    }
  }

  function armTimers() {
    clearTimers()
    warned = false
    if (!user.token) return
    const ms = idleMs()
    const warnAt = Math.max(ms - 60_000, ms * 0.85)
    warnTimer = setTimeout(() => {
      if (!user.token || warned) return
      warned = true
      ElMessage.warning('会话即将超时，请继续操作以保持登录')
    }, warnAt)
    idleTimer = setTimeout(() => {
      void forceLogout('会话已超时（长时间未操作），请重新登录')
    }, ms)
  }

  function onActivity() {
    if (!user.token) return
    armTimers()
  }

  function bind() {
    for (const ev of ACTIVITY_EVENTS) {
      window.addEventListener(ev, onActivity, { passive: true })
    }
    armTimers()
  }

  function unbind() {
    for (const ev of ACTIVITY_EVENTS) {
      window.removeEventListener(ev, onActivity)
    }
    clearTimers()
  }

  onMounted(() => {
    bind()
  })
  onUnmounted(() => {
    unbind()
  })

  watch(
    () => user.token,
    (t) => {
      if (t) armTimers()
      else clearTimers()
    },
  )

  watch(
    () => user.sessionIdleTimeoutMinutes,
    () => {
      if (user.token) armTimers()
    },
  )
}
