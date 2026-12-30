import { computed } from 'vue'
import { useUserStore } from '@/stores/user'

/** 页面权限码 → 路由 path */
export const PAGE_PERM_BY_PATH: Record<string, string> = {
  '/vulnerabilities': 'vuln.list',
  '/vulnerabilities/reports': 'vuln.report',
  '/vulnerabilities/entry': 'vuln.entry',
  '/vulnerabilities/baseline': 'vuln.baseline',
  '/vulnerabilities/whitelist': 'vuln.whitelist',
  '/vulnerabilities/regulatory': 'vuln.regulatory',
  '/vulnerabilities/campaigns': 'vuln.campaign',
  '/vulnerabilities/risk': 'vuln.list',
  '/assets/projects': 'asset.projects',
  '/assets/app-systems': 'asset.app-systems',
  '/assets/app-subsystems': 'asset.app-subsystems',
  '/assets/repos': 'asset.repos',
  '/discovery/tasks': 'discovery.tasks',
  '/discovery/compare': 'discovery.compare',
  '/discovery/gate': 'discovery.gate',
  '/discovery/sync': 'discovery.tasks.sync',
  '/discovery/tools': 'discovery.tools',
  '/discovery/cleansing': 'discovery.cleansing',
  '/profiles/security': 'profile.security',
  '/workbench/posture': 'workbench.posture',
  '/work-orders/todos': 'vuln.todo',
  '/work-orders/timing': 'vuln.todo',
  '/system/org': 'system.org',
  '/system/users': 'system.users',
  '/system/roles': 'system.roles',
  '/system/logs': 'system.logs',
  '/system/ops-logs': 'system.logs',
  '/system/config': 'system.config',
  '/system/ai-config': 'system.ai-config',
  '/system/vuln-config': 'system.vuln-config',
  '/system/field-catalog': 'system.field-catalog',
  '/system/update': 'system.update',
  '/system/password-policy': 'system.password-policy',
  '/system/notifications': 'system.notifications',
  '/system/workflows': 'system.workflows',
  '/system/account': 'system.account',
}

export function usePermission() {
  const user = useUserStore()

  const permSet = computed(() => {
    const menus = user.me?.menus
    if (!menus) return null
    return new Set(menus)
  })

  function can(code: string) {
    const set = permSet.value
    if (!set) return true
    return set.has(code)
  }

  function canAny(...codes: string[]) {
    return codes.some((c) => can(c))
  }

  function canPagePath(path: string) {
    if (path.startsWith('/vulnerabilities/') && /^\/vulnerabilities\/\d+$/.test(path)) {
      return can('vuln.detail') || can('vuln.list')
    }
    if (path.startsWith('/vulnerabilities/reports')) {
      return can('vuln.report') || can('vuln.list') || can('discovery.tasks')
    }
    const code = PAGE_PERM_BY_PATH[path]
    if (!code) return true
    if (path === '/discovery/sync') {
      return can('discovery.tasks.sync') || can('discovery.sync') || can('discovery.sync.run')
    }
    return can(code)
  }

  return { can, canAny, canPagePath, permSet }
}
