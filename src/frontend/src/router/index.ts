import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import MainLayout from '@/layouts/MainLayout.vue'
import { useUserStore } from '@/stores/user'
import { FEATURE_PLATFORM_UPDATE } from '@/config/features'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/auth/Login.vue'),
    meta: { public: true },
  },
  {
    path: '/',
    component: MainLayout,
    redirect: '/workbench/posture',
    children: [
      {
        path: 'vulnerabilities',
        name: 'vuln-list',
        component: () => import('@/views/vuln/List.vue'),
        meta: { module: 'vuln', title: '漏洞列表', perm: 'vuln.list' },
      },
      {
        path: 'vulnerabilities/entry',
        name: 'vuln-entry',
        component: () => import('@/views/vuln/Entry.vue'),
        meta: { module: 'vuln', title: '录入漏洞', perm: 'vuln.entry' },
      },
      {
        path: 'vulnerabilities/reports',
        name: 'vuln-reports',
        component: () => import('@/views/vuln/ReportList.vue'),
        meta: { module: 'vuln', title: '报告中心', perm: 'vuln.report' },
      },
      {
        path: 'vulnerabilities/baseline',
        name: 'vuln-baseline',
        component: () => import('@/views/vuln/Baseline.vue'),
        meta: { module: 'vuln', title: '漏洞基线', perm: 'vuln.baseline' },
      },
      {
        path: 'vulnerabilities/whitelist',
        name: 'vuln-whitelist',
        component: () => import('@/views/vuln/Whitelist.vue'),
        meta: { module: 'vuln', title: '漏洞白名单', perm: 'vuln.whitelist' },
      },
      {
        path: 'vulnerabilities/regulatory',
        name: 'vuln-regulatory',
        component: () => import('@/views/vuln/RegulatoryList.vue'),
        meta: { module: 'vuln', title: '监管漏洞', perm: 'vuln.regulatory' },
      },
      {
        path: 'vulnerabilities/campaigns',
        name: 'vuln-campaigns',
        component: () => import('@/views/vuln/CampaignList.vue'),
        meta: { module: 'vuln', title: '漏洞战役', perm: 'vuln.campaign' },
      },
      {
        path: 'vulnerabilities/campaigns/:id',
        name: 'vuln-campaign-detail',
        component: () => import('@/views/vuln/CampaignDetail.vue'),
        meta: { module: 'vuln', title: '战役详情', perm: 'vuln.campaign' },
      },
      {
        path: 'vulnerabilities/risk',
        name: 'vuln-risk',
        component: () => import('@/views/vuln/RiskAnalysis.vue'),
        meta: { module: 'vuln', title: '风险排查', perm: 'vuln.list' },
      },
      {
        path: 'workbench/posture',
        name: 'workbench-posture',
        component: () => import('@/views/workbench/Posture.vue'),
        meta: { module: 'posture', title: '漏洞态势', perm: 'workbench.posture' },
      },
      {
        path: 'work-orders/todos',
        name: 'work-order-todos',
        component: () => import('@/views/vuln/TodoCenter.vue'),
        meta: { module: 'workorder', title: '我的待办', perm: 'vuln.todo' },
      },
      {
        path: 'work-orders/timing',
        name: 'work-order-timing',
        component: () => import('@/views/workorder/TimingScreen.vue'),
        meta: { module: 'workorder', title: '处理时效', perm: 'vuln.todo' },
      },
      {
        path: 'notifications',
        name: 'notify-inbox',
        component: () => import('@/views/notify/Inbox.vue'),
        meta: { module: 'workorder', title: '消息' },
      },
      {
        path: 'work-orders/:id',
        name: 'work-order-detail',
        component: () => import('@/views/vuln/WorkOrderDetail.vue'),
        meta: { module: 'workorder', title: '工单详情', perm: 'vuln.workorder' },
      },
      {
        path: 'vulnerabilities/:id',
        name: 'vuln-detail',
        component: () => import('@/views/vuln/Detail.vue'),
        meta: { module: 'vuln', title: '漏洞详情', perm: 'vuln.detail' },
      },
      {
        path: 'assets/projects',
        name: 'asset-projects',
        component: () => import('@/views/asset/Projects.vue'),
        meta: { module: 'asset', title: '项目资产', perm: 'asset.projects' },
      },
      {
        path: 'assets/app-systems',
        name: 'asset-systems',
        component: () => import('@/views/asset/AppSystems.vue'),
        meta: { module: 'asset', title: '应用系统', perm: 'asset.app-systems' },
      },
      {
        path: 'assets/app-subsystems',
        name: 'asset-subsystems',
        component: () => import('@/views/asset/Subsystems.vue'),
        meta: { module: 'asset', title: '系统模块', perm: 'asset.app-subsystems' },
      },
      {
        path: 'assets/repos',
        name: 'asset-repos',
        component: () => import('@/views/asset/AssetRepos.vue'),
        meta: { module: 'asset', title: '仓库地址管理', perm: 'asset.repos' },
      },
      {
        path: 'discovery/tasks',
        name: 'scan-tasks',
        component: () => import('@/views/discovery/ScanTasks.vue'),
        meta: { module: 'vuln', title: '任务列表', perm: 'discovery.tasks' },
      },
      {
        path: 'discovery/compare',
        name: 'scan-compare',
        component: () => import('@/views/discovery/Compare.vue'),
        meta: { module: 'vuln', title: '扫描对比', perm: 'discovery.compare' },
      },
      {
        path: 'discovery/gate',
        name: 'scan-gate',
        component: () => import('@/views/discovery/GatePolicies.vue'),
        meta: { module: 'vuln', title: '任务门禁', perm: 'discovery.gate' },
      },
      {
        path: 'discovery/sync',
        name: 'tool-sync',
        component: () => import('@/views/discovery/Sync.vue'),
        meta: { module: 'vuln', title: '发起检测任务', perm: 'discovery.tasks.sync', hidden: true },
      },
      {
        path: 'discovery/tools',
        name: 'discovery-tools',
        component: () => import('@/views/discovery/Tools.vue'),
        meta: { module: 'system', title: '工具实例', perm: 'discovery.tools' },
      },
      {
        path: 'discovery/cleansing',
        name: 'discovery-cleansing',
        component: () => import('@/views/discovery/Cleansing.vue'),
        meta: { module: 'system', title: '清洗映射配置', perm: 'discovery.cleansing' },
      },
      {
        path: 'profiles/security',
        name: 'security-profile',
        component: () => import('@/views/profile/SecurityProfile.vue'),
        meta: { module: 'asset', title: '漏洞画像', perm: 'profile.security' },
      },
      {
        path: 'system/org',
        name: 'system-org',
        component: () => import('@/views/system/Org.vue'),
        meta: { module: 'system', title: '组织架构', perm: 'system.org' },
      },
      {
        path: 'system/users',
        name: 'system-users',
        component: () => import('@/views/system/Users.vue'),
        meta: { module: 'system', title: '人员维护', perm: 'system.users' },
      },
      {
        path: 'system/roles',
        name: 'system-roles',
        component: () => import('@/views/system/Roles.vue'),
        meta: { module: 'system', title: '角色权限', perm: 'system.roles' },
      },
      {
        path: 'system/logs',
        name: 'system-logs',
        component: () => import('@/views/system/Logs.vue'),
        meta: { module: 'system', title: '日志管理', perm: 'system.logs' },
      },
      {
        path: 'system/ops-logs',
        name: 'system-ops-logs',
        component: () => import('@/views/system/OpsLogs.vue'),
        meta: { module: 'system', title: '运维日志', perm: 'system.logs' },
      },
      {
        path: 'system/config',
        name: 'system-config',
        component: () => import('@/views/system/Config.vue'),
        meta: { module: 'system', title: '系统信息配置', perm: 'system.config' },
      },
      {
        path: 'system/ai-config',
        name: 'system-ai-config',
        component: () => import('@/views/system/AiModelConfig.vue'),
        meta: { module: 'system', title: '大模型配置', perm: 'system.ai-config' },
      },
      {
        path: 'system/vuln-config',
        name: 'system-vuln-config',
        component: () => import('@/views/system/VulnConfig.vue'),
        meta: { module: 'system', title: '漏洞信息配置', perm: 'system.vuln-config' },
      },
      {
        path: 'system/field-catalog',
        name: 'system-field-catalog',
        component: () => import('@/views/system/FieldCatalog.vue'),
        meta: { module: 'system', title: '漏洞字段目录', perm: 'system.field-catalog' },
      },
      {
        path: 'system/vuln-tags',
        name: 'system-vuln-tags',
        component: () => import('@/views/system/VulnTags.vue'),
        meta: { module: 'system', title: '漏洞标签', perm: 'system.vuln-tags' },
      },
      {
        path: 'system/update',
        name: 'system-update',
        component: () => import('@/views/system/PlatformUpdate.vue'),
        meta: { module: 'system', title: '平台更新', perm: 'system.update' },
      },
      {
        path: 'system/password-policy',
        name: 'system-password-policy',
        component: () => import('@/views/system/PasswordPolicy.vue'),
        meta: { module: 'system', title: '密码策略管理', perm: 'system.password-policy' },
      },
      {
        path: 'system/notifications',
        name: 'system-notifications',
        component: () => import('@/views/system/NotificationEvents.vue'),
        meta: { module: 'system', title: '消息通知', perm: 'system.notifications' },
      },
      {
        path: 'system/workflows',
        name: 'system-workflows',
        component: () => import('@/views/system/Workflows.vue'),
        meta: { module: 'system', title: '流程管理', perm: 'system.workflows' },
      },
      {
        path: 'system/account',
        name: 'system-account',
        component: () => import('@/views/auth/Account.vue'),
        meta: { module: 'system', title: '账号与改密', perm: 'system.account' },
      },
    ],
  },
]

const HOME_FALLBACKS = [
  'workbench.posture',
  'vuln.todo',
  'vuln.list',
  'asset.projects',
  'discovery.tasks',
  'profile.security',
  'system.account',
] as const

const HOME_PATHS: Record<string, string> = {
  'workbench.posture': '/workbench/posture',
  'vuln.todo': '/work-orders/todos',
  'vuln.list': '/vulnerabilities',
  'asset.projects': '/assets/projects',
  'discovery.tasks': '/discovery/tasks',
  'profile.security': '/assets/projects',
  'system.account': '/system/account',
}

export function firstAllowedPath(menus?: string[] | null): string {
  const hit = HOME_FALLBACKS.find((c) => menus?.includes(c))
  return hit ? HOME_PATHS[hit] : '/system/account'
}

function canEnter(toPath: string, perm: string | undefined, menus: string[]): boolean {
  if (!perm) return true
  if (menus.includes(perm)) return true
  if (
    perm === 'vuln.entry' &&
    (menus.includes('vuln.list') ||
      menus.includes('vuln.list.create') ||
      menus.includes('vuln.entry.save'))
  ) {
    return true
  }
  if (perm === 'vuln.detail' && menus.includes('vuln.list')) return true
  if (perm === 'vuln.report' && (menus.includes('vuln.list') || menus.includes('discovery.tasks'))) return true
  if (perm === 'vuln.workorder' && menus.includes('vuln.todo')) return true
  // 发起检测任务：按钮权限是 discovery.tasks.sync，旧「工具同步」页是 discovery.sync
  if (
    (perm === 'discovery.tasks.sync' || perm === 'discovery.sync') &&
    (menus.includes('discovery.tasks.sync') ||
      menus.includes('discovery.sync') ||
      menus.includes('discovery.sync.run'))
  ) {
    return true
  }
  if (toPath === '/system/account') return true
  return false
}

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach(async (to) => {
  const user = useUserStore()
  if (to.meta.public) {
    if (user.isLoggedIn && to.path === '/login') {
      try {
        if (!user.me) await user.loadMe()
        if (user.me) {
          if (user.me.mustChangePassword) {
            return '/system/account'
          }
          const redirect = typeof to.query.redirect === 'string' ? to.query.redirect : ''
          const dest = redirect.startsWith('/') && !redirect.startsWith('/login')
            ? redirect
            : firstAllowedPath(user.me.menus)
          if (dest !== '/login') return dest
        }
      } catch {
        user.clearSession()
      }
    }
    return true
  }
  if (!user.isLoggedIn) {
    return { path: '/login', query: { redirect: to.fullPath } }
  }
  if (!user.me) {
    try {
      await user.loadMe()
    } catch {
      user.clearSession()
      return { path: '/login', query: { redirect: to.fullPath } }
    }
  }
  if (user.me?.mustChangePassword && to.path !== '/system/account') {
    return '/system/account'
  }
  if (!FEATURE_PLATFORM_UPDATE && to.path === '/system/update') {
    return '/system/config'
  }
  const pagePerm = to.meta.perm as string | undefined
  const menus = user.me?.menus || []
  if (pagePerm && user.me?.menus && !canEnter(to.path, pagePerm, menus)) {
    const dest = firstAllowedPath(menus)
    if (dest === to.path) return true
    return dest
  }
  return true
})

export default router
