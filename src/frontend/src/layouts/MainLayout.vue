<template>
  <div class="layout">
    <header class="app-header">
      <div class="brand">
        <img class="brand-logo" :src="branding.logoUrl || '/logo.png'" alt="" />
        <span>{{ branding.productName }}</span>
        <span class="brand-ver">v{{ branding.productVersion }}</span>
      </div>
      <nav class="top-nav">
        <button
          v-for="m in visibleModules"
          :key="m.key"
          type="button"
          class="top-nav-btn"
          :class="{ active: activeModule === m.key }"
          :aria-label="m.label"
          :title="m.label"
          @click="onModuleSelect(m.key)"
        >
          <svg v-if="m.key === 'posture'" class="top-nav-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M1 12l4-4 3 2 6-7" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>
          <svg v-else-if="m.key === 'workorder'" class="top-nav-icon" viewBox="0 0 16 16" aria-hidden="true"><rect x="2" y="3" width="12" height="10" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2 6h12" stroke="currentColor" stroke-width="1.4"/></svg>
          <svg v-else-if="m.key === 'vuln'" class="top-nav-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5l5 2v4.2c0 3-2.1 4.8-5 5.8-2.9-1-5-2.8-5-5.8V3.5l5-2z" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>
          <svg v-else-if="m.key === 'asset'" class="top-nav-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 11l6 3 6-3M2 8l6 3 6-3M8 2L2 5l6 3 6-3-6-3z" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>
          <svg v-else class="top-nav-icon" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.2 3.2l1.4 1.4M11.4 11.4l1.4 1.4M3.2 12.8l1.4-1.4M11.4 4.6l1.4-1.4" stroke="currentColor" stroke-width="1.2"/></svg>
          <span>{{ m.short }}</span>
        </button>
      </nav>
      <div class="header-user">
        <div class="theme-switch" role="group" aria-label="界面风格">
          <button type="button" :class="{ active: theme === 'dark' }" @click="setTheme('dark')">暗色</button>
          <button type="button" :class="{ active: theme === 'light' }" @click="setTheme('light')">亮色</button>
        </div>
        <NotifyBell />
        <el-dropdown trigger="click" @command="onUserCommand">
          <span class="user-trigger">
            {{ formatUserLabel({ displayName: user.displayName, username: user.username }) }}
            <span class="role-tag">{{ (user.roleNames[0] || user.roles[0]) || '' }}</span>
          </span>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="account">账号与改密</el-dropdown-item>
              <el-dropdown-item divided command="logout">退出登录</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </header>

    <div class="body-row">
      <aside class="sidebar" :class="{ 'is-icon': navMode === 'icon' }">
        <div class="sidebar-scroll">
          <div v-if="navMode !== 'icon'" class="sub-nav-title">{{ moduleTitle }}</div>
          <template v-for="(group, gi) in sideGroups" :key="group.title || gi">
            <button
              v-if="group.title"
              type="button"
              class="sub-nav-group"
              :class="{
                first: gi === 0,
                collapsed: !group.path && isGroupCollapsed(group.title),
                'has-active': group.path ? isActive(group.path) : groupHasActive(group.items),
                leaf: !!group.path,
                active: !!group.path && isActive(group.path),
              }"
              :aria-label="group.title"
              :title="navMode === 'icon' && group.path ? group.title : undefined"
              :aria-expanded="group.path ? undefined : !isGroupCollapsed(group.title)"
              @click="group.path ? router.push(group.path) : toggleGroup(group.title)"
            >
              <span v-if="!group.path" class="sub-nav-caret" aria-hidden="true"></span>
              <SideNavIcon v-if="group.path && navMode === 'icon'" :path="group.path" :title="group.title" />
              <span v-else class="sub-nav-group-label">{{ group.title }}</span>
            </button>
            <template v-if="!group.path && !isGroupCollapsed(group.title)">
              <button
                v-for="item in group.items"
                :key="item.path"
                type="button"
                class="sub-nav-btn"
                :class="{
                  active: isActive(item.path),
                  child: item.indent,
                  'parent-of-active': isParentOfActive(item),
                }"
                :aria-label="item.title"
                :title="navMode === 'icon' ? item.title : undefined"
                @click="router.push(item.path)"
              >
                <SideNavIcon v-if="navMode === 'icon'" :path="item.path" :title="item.title" />
                <template v-else>
                  <span v-if="item.indent" class="sub-nav-branch" aria-hidden="true"></span>
                  {{ item.title }}
                </template>
              </button>
            </template>
          </template>
        </div>
        <div class="sidebar-mode-switch" role="group" aria-label="侧栏显示">
          <button type="button" :class="{ active: navMode === 'icon' }" @click="setNavMode('icon')">图标</button>
          <button type="button" :class="{ active: navMode === 'text' }" @click="setNavMode('text')">文字</button>
        </div>
      </aside>
      <main class="main">
        <router-view />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useUserStore } from '@/stores/user'
import { useBrandingStore } from '@/stores/branding'
import { usePermission } from '@/composables/usePermission'
import { formatUserLabel } from '@/utils/user'
import { FEATURE_PLATFORM_UPDATE } from '@/config/features'
import NotifyBell from '@/components/NotifyBell.vue'
import SideNavIcon from '@/components/SideNavIcon.vue'
import { applyTheme, readTheme, type ThemeName } from '@/utils/theme'
import {
  persistSidebarNavMode,
  readSidebarNavMode,
  type SidebarNavMode,
} from '@/utils/sidebarNav'

const route = useRoute()
const router = useRouter()
const user = useUserStore()
const branding = useBrandingStore()
const { can, canAny } = usePermission()
const theme = ref<ThemeName>(readTheme())
// 没记过时默认图标。文字模式才回到 210px 全称菜单。
const navMode = ref<SidebarNavMode>(readSidebarNavMode())

function setTheme(next: ThemeName) {
  theme.value = next
  applyTheme(next, true)
}

function setNavMode(next: SidebarNavMode) {
  navMode.value = next
  persistSidebarNavMode(next)
}

const modules = [
  {
    key: 'posture',
    label: '漏洞态势',
    short: '态势',
    home: '/workbench/posture',
    pageCodes: ['workbench.posture'],
  },
  {
    key: 'workorder',
    label: '工作台',
    short: '待办',
    home: '/work-orders/todos',
    pageCodes: ['vuln.todo', 'vuln.workorder', 'notify.inbox'],
  },
  {
    key: 'vuln',
    label: '漏洞中心',
    short: '漏洞',
    home: '/vulnerabilities',
    pageCodes: ['vuln.list', 'vuln.entry', 'vuln.detail', 'vuln.baseline', 'vuln.whitelist', 'vuln.regulatory', 'vuln.campaign', 'vuln.report', 'discovery.tasks', 'discovery.compare', 'discovery.gate'],
  },
  {
    key: 'asset',
    label: '资产库',
    short: '资产',
    home: '/assets/projects',
    pageCodes: ['asset.projects', 'asset.app-systems', 'asset.app-subsystems', 'asset.repos', 'profile.security'],
  },
  {
    key: 'system',
    label: '系统管理',
    short: '系统',
    home: '/system/org',
    pageCodes: [
      'system.org',
      'system.users',
      'system.roles',
      'system.logs',
      'system.config',
      'system.ai-config',
      'system.vuln-config',
      'system.field-catalog',
      'system.vuln-tags',
      ...(FEATURE_PLATFORM_UPDATE ? (['system.update'] as const) : []),
      'system.password-policy',
      'system.notifications',
      'discovery.tools',
      'discovery.cleansing',
      'system.workflows',
      'system.account',
    ],
  },
]

type SideMenuItem = {
  path: string
  title: string
  menuCode: string
  indent?: boolean
  childOf?: string
  group?: string
  /** 与「漏洞数据」同级的独立二级目录，点击即进入页面 */
  asGroup?: boolean
}

const menusByModule: Record<string, SideMenuItem[]> = {
  posture: [
    { path: '/workbench/posture', title: '漏洞态势', menuCode: 'workbench.posture', asGroup: true },
  ],
  vuln: [
    { path: '/vulnerabilities', title: '漏洞列表', menuCode: 'vuln.list', group: '漏洞数据' },
    { path: '/vulnerabilities/baseline', title: '漏洞基线', menuCode: 'vuln.baseline', group: '漏洞数据' },
    { path: '/vulnerabilities/whitelist', title: '漏洞白名单', menuCode: 'vuln.whitelist', group: '漏洞数据' },
    { path: '/vulnerabilities/regulatory', title: '监管漏洞', menuCode: 'vuln.regulatory', group: '漏洞数据' },
    { path: '/vulnerabilities/campaigns', title: '漏洞战役', menuCode: 'vuln.campaign', group: '漏洞数据' },
    { path: '/vulnerabilities/risk', title: '风险排查', menuCode: 'vuln.list', group: '漏洞数据' },
    { path: '/discovery/tasks', title: '任务列表', menuCode: 'discovery.tasks', group: '扫描发现' },
    { path: '/discovery/compare', title: '扫描对比', menuCode: 'discovery.compare', group: '扫描发现' },
    { path: '/discovery/gate', title: '任务门禁', menuCode: 'discovery.gate', group: '扫描发现' },
    { path: '/vulnerabilities/reports', title: '报告列表', menuCode: 'vuln.report', group: '报告中心' },
  ],
  workorder: [
    { path: '/work-orders/todos', title: '我的待办', menuCode: 'vuln.todo' },
    { path: '/work-orders/timing', title: '处理时效', menuCode: 'vuln.todo' },
    { path: '/notifications', title: '消息', menuCode: 'notify.inbox' },
  ],
  asset: [
    { path: '/assets/projects', title: '项目资产', menuCode: 'asset.projects', group: '项目' },
    { path: '/assets/app-systems', title: '应用系统', menuCode: 'asset.app-systems', group: '应用' },
    {
      path: '/assets/app-subsystems',
      title: '系统模块',
      menuCode: 'asset.app-subsystems',
      indent: true,
      childOf: '/assets/app-systems',
      group: '应用',
    },
    {
      path: '/assets/repos',
      title: '仓库地址管理',
      menuCode: 'asset.repos',
      indent: true,
      childOf: '/assets/app-systems',
      group: '应用',
    },
  ],
  system: [
    { path: '/system/org', title: '组织架构', menuCode: 'system.org', group: '组织权限' },
    { path: '/system/users', title: '人员维护', menuCode: 'system.users', group: '组织权限' },
    { path: '/system/roles', title: '角色权限', menuCode: 'system.roles', group: '组织权限' },
    { path: '/system/account', title: '账号与改密', menuCode: 'system.account', group: '组织权限' },
    { path: '/system/config', title: '系统信息配置', menuCode: 'system.config', group: '平台配置' },
    { path: '/system/ai-config', title: '大模型配置', menuCode: 'system.ai-config', group: '平台配置' },
    { path: '/system/vuln-config', title: '漏洞信息配置', menuCode: 'system.vuln-config', group: '平台配置' },
    { path: '/system/field-catalog', title: '漏洞字段目录', menuCode: 'system.field-catalog', group: '平台配置' },
    { path: '/system/vuln-tags', title: '漏洞标签', menuCode: 'system.vuln-tags', group: '平台配置' },
    ...(FEATURE_PLATFORM_UPDATE
      ? [{ path: '/system/update', title: '平台更新', menuCode: 'system.update', group: '平台配置' }]
      : []),
    { path: '/system/password-policy', title: '密码策略管理', menuCode: 'system.password-policy', group: '平台配置' },
    { path: '/system/notifications', title: '消息通知', menuCode: 'system.notifications', group: '平台配置' },
    { path: '/discovery/tools', title: '工具实例', menuCode: 'discovery.tools', group: '检测接入' },
    { path: '/discovery/cleansing', title: '清洗映射配置', menuCode: 'discovery.cleansing', group: '检测接入' },
    { path: '/system/workflows', title: '流程管理', menuCode: 'system.workflows', group: '流程' },
    { path: '/system/logs', title: '日志管理', menuCode: 'system.logs', group: '审计' },
    { path: '/system/ops-logs', title: '运维日志', menuCode: 'system.logs', group: '审计' },
  ],
}

const visibleModules = computed(() =>
  modules.filter((m) => canAny(...m.pageCodes)),
)

const activeModule = computed(() => (route.meta.module as string) || 'workorder')
const sideMenus = computed(() => {
  const all = menusByModule[activeModule.value] || []
  const visible = all.filter(
    (item) =>
      can(item.menuCode) ||
      (item.menuCode === 'vuln.report' && (can('vuln.list') || can('discovery.tasks'))),
  )
  const paths = new Set(visible.map((item) => item.path))
  return visible.map((item) =>
    item.childOf && !paths.has(item.childOf) ? { ...item, indent: false } : item,
  )
})
const sideGroups = computed(() => {
  const groups: { title: string | null; items: SideMenuItem[]; path?: string }[] = []
  for (const item of sideMenus.value) {
    if (item.asGroup) {
      groups.push({ title: item.title, items: [], path: item.path })
      continue
    }
    const title = item.group || null
    const last = groups[groups.length - 1]
    if (last && last.title === title && !last.path) last.items.push(item)
    else groups.push({ title, items: [item] })
  }
  return groups
})
const moduleTitle = computed(() => modules.find((m) => m.key === activeModule.value)?.label || '')

function isParentOfActive(item: SideMenuItem) {
  if (item.indent || !item.path) return false
  return (menusByModule[activeModule.value] || []).some(
    (m) => m.childOf === item.path && isActive(m.path),
  )
}

function isActive(path: string) {
  if (path === '/vulnerabilities') {
    return route.path === '/vulnerabilities' || /^\/vulnerabilities\/\d+$/.test(route.path)
  }
  if (path === '/work-orders/todos') {
    return route.path === '/work-orders/todos' || /^\/work-orders\/\d+$/.test(route.path)
  }
  // 从任务列表发起检测：同步页无独立侧栏项，高亮「任务列表」
  if (path === '/discovery/tasks' && route.path === '/discovery/sync') {
    return true
  }
  // 漏洞画像从资产库进入：按范围高亮对应侧栏
  if (route.path.startsWith('/profiles/security')) {
    const t = String(route.query.scopeType || '')
    if (t === 'APP_SYSTEM') return path === '/assets/app-systems'
    if (t === 'APP_SUBSYSTEM') return path === '/assets/app-subsystems'
    if (t === 'PROJECT') return path === '/assets/projects'
    return path === '/assets/projects'
  }
  return route.path === path || route.path.startsWith(path + '/')
}

function onModuleSelect(key: string) {
  const mod = visibleModules.value.find((m) => m.key === key) || modules.find((m) => m.key === key)
  if (!mod) return
  const side = menusByModule[mod.key] || []
  const first = side.find((s) => can(s.menuCode))
  router.push(first?.path || mod.home)
}

async function onUserCommand(cmd: string) {
  if (cmd === 'account') router.push('/system/account')
  if (cmd === 'logout') {
    await user.logout()
    router.replace('/login')
  }
}

const COLLAPSE_KEY = 'vuln.sidebarCollapsed'
const collapsedGroups = ref<Record<string, boolean>>({})

function loadCollapsed() {
  try {
    const raw = localStorage.getItem(COLLAPSE_KEY)
    collapsedGroups.value = raw ? (JSON.parse(raw) as Record<string, boolean>) : {}
  } catch {
    collapsedGroups.value = {}
  }
}

function persistCollapsed() {
  localStorage.setItem(COLLAPSE_KEY, JSON.stringify(collapsedGroups.value))
}

function groupStorageKey(title: string) {
  return `${activeModule.value}:${title}`
}

function isGroupCollapsed(title: string | null) {
  if (!title) return false
  return !!collapsedGroups.value[groupStorageKey(title)]
}

function groupHasActive(items: SideMenuItem[]) {
  return items.some((item) => isActive(item.path))
}

function toggleGroup(title: string | null) {
  if (!title) return
  const key = groupStorageKey(title)
  collapsedGroups.value = { ...collapsedGroups.value, [key]: !collapsedGroups.value[key] }
  persistCollapsed()
}

function expandActiveGroups() {
  let changed = false
  const next = { ...collapsedGroups.value }
  for (const group of sideGroups.value) {
    if (!group.title || !groupHasActive(group.items)) continue
    const key = groupStorageKey(group.title)
    if (next[key]) {
      next[key] = false
      changed = true
    }
  }
  if (changed) {
    collapsedGroups.value = next
    persistCollapsed()
  }
}

watch(
  () => [route.path, activeModule.value] as const,
  () => expandActiveGroups(),
)

onMounted(() => {
  loadCollapsed()
  branding.load()
  if (user.isLoggedIn) user.loadMe()
  expandActiveGroups()
})
</script>

<style scoped>
.layout {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 100%;
  background: var(--bg);
}

.app-header {
  display: flex;
  align-items: center;
  gap: 24px;
  padding: 0 20px;
  height: 40px;
  flex-shrink: 0;
  background: var(--chrome);
  color: var(--nav-strong);
  border-bottom: 1px solid var(--nav-line);
}

.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  font-size: 15px;
  white-space: nowrap;
  letter-spacing: 0.01em;
}
.brand-logo {
  width: 26px;
  height: 26px;
  object-fit: cover;
  border: 1px solid var(--nav-line);
}
.brand-ver {
  font-size: 12px;
  font-weight: 500;
  color: var(--nav-faint);
}

.top-nav {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: 1;
  min-width: 0;
}

.top-nav-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border: none;
  background: transparent;
  color: var(--nav-text);
  padding: 0 12px;
  height: 40px;
  cursor: pointer;
  font-size: 13px;
  font-family: inherit;
}
.top-nav-icon {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
}

.top-nav-btn:hover {
  background: var(--nav-hover-bg);
  color: var(--nav-strong);
}

.top-nav-btn.active {
  color: var(--nav-active);
  font-weight: 600;
  box-shadow: inset 0 -2px 0 var(--nav-active);
}
.top-nav-btn.active .top-nav-icon {
  stroke-width: 2;
}

.header-user {
  font-size: 13px;
  color: var(--nav-muted);
  white-space: nowrap;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 8px;
}

.theme-switch {
  display: inline-flex;
  padding: 2px;
  border: 1px solid var(--nav-line);
  background: var(--nav-hover-bg);
}
.theme-switch button {
  border: 0;
  background: transparent;
  color: var(--nav-muted);
  font: inherit;
  font-size: 12px;
  padding: 3px 8px;
  cursor: pointer;
}
.theme-switch button.active {
  background: var(--accent);
  color: var(--btn-ink);
}

.user-trigger {
  cursor: pointer;
  color: var(--text-regular);
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.role-tag {
  font-size: 11px;
  color: var(--nav-faint);
  padding: 2px 6px;
  border: 1px solid var(--nav-line);
  background: rgba(255, 255, 255, 0.03);
}

.body-row {
  display: flex;
  flex: 1;
  min-height: 0;
  width: 100%;
}

.sidebar {
  display: flex;
  flex-direction: column;
  width: 210px;
  flex-shrink: 0;
  background: var(--sidebar);
  border-right: 1px solid var(--nav-line);
  padding: 12px 8px 8px;
  overflow: hidden;
}

.sidebar.is-icon {
  width: 72px;
  padding: 8px 4px 8px;
}

.sidebar-scroll {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
}

.sidebar-mode-switch {
  display: flex;
  flex-shrink: 0;
  margin-top: 8px;
  padding: 2px;
  border: 1px solid var(--nav-line);
  background: var(--nav-hover-bg);
}
.sidebar-mode-switch button {
  flex: 1;
  border: 0;
  background: transparent;
  color: var(--nav-muted);
  font: inherit;
  font-size: 12px;
  padding: 4px 0;
  cursor: pointer;
}
.sidebar-mode-switch button.active {
  background: var(--accent);
  color: var(--btn-ink);
}
.sidebar.is-icon .sidebar-mode-switch {
  flex-direction: column;
}
.sidebar.is-icon .sidebar-mode-switch button {
  padding: 5px 0;
}

.sub-nav-title {
  font-size: 12px;
  font-weight: 600;
  color: var(--nav-muted);
  padding: 4px 10px 10px;
}

.sub-nav-group {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  margin: 10px 0 2px;
  padding: 7px 8px;
  border: none;
  border-top: 1px solid var(--nav-line);
  background: transparent;
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  color: var(--nav-group);
  font-family: inherit;
  text-align: left;
}

.sub-nav-group.first {
  margin-top: 0;
  padding-top: 4px;
  border-top: none;
}

.sidebar.is-icon .sub-nav-group {
  flex-direction: column;
  justify-content: center;
  gap: 2px;
  margin: 8px 0 2px;
  padding: 6px 2px;
  font-size: 11px;
  line-height: 1.25;
  text-align: center;
}
.sidebar.is-icon .sub-nav-group.first {
  margin-top: 0;
  padding-top: 4px;
}
.sidebar.is-icon .sub-nav-group-label {
  flex: none;
  width: 100%;
  white-space: normal;
  word-break: keep-all;
}
.sidebar.is-icon .sub-nav-group.leaf {
  padding: 8px 0;
}
.sidebar.is-icon .sub-nav-group.collapsed.has-active::after {
  margin-top: 2px;
}

.sub-nav-group:hover {
  color: var(--nav-group-hover);
}

.sub-nav-group.has-active {
  color: var(--nav-group-active);
}

.sub-nav-group.leaf {
  border-radius: 0;
}

.sub-nav-group.leaf:hover {
  background: var(--nav-hover-bg);
  color: var(--nav-strong);
}

.sub-nav-group.leaf.active {
  background: var(--nav-active-bg-strong);
  color: var(--nav-active);
  font-weight: 600;
}

.sub-nav-group-label {
  flex: 1;
  min-width: 0;
}

.sub-nav-caret {
  width: 0;
  height: 0;
  border-top: 4px solid transparent;
  border-bottom: 4px solid transparent;
  border-left: 5px solid currentColor;
  transform: rotate(90deg);
  transition: transform 0.15s ease;
  flex-shrink: 0;
}

.sub-nav-group.collapsed .sub-nav-caret {
  transform: rotate(0deg);
}

.sub-nav-group.collapsed.has-active::after {
  content: '';
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent);
  flex-shrink: 0;
}

.sub-nav-btn {
  display: flex;
  align-items: center;
  gap: 6px;
  width: calc(100% - 8px);
  margin-left: 8px;
  text-align: left;
  border: none;
  background: transparent;
  color: var(--nav-text);
  padding: 7px 10px;
  cursor: pointer;
  font-size: 12px;
  font-weight: 400;
  font-family: inherit;
}

.sub-nav-btn:hover {
  background: var(--nav-hover-bg);
  color: var(--nav-strong);
}

.sub-nav-btn.active {
  background: var(--nav-active-bg-strong);
  color: var(--nav-active);
  font-weight: 600;
}

.sub-nav-btn.parent-of-active {
  color: var(--nav-parent);
}

.sidebar.is-icon .sub-nav-btn {
  justify-content: center;
  width: 100%;
  margin-left: 0;
  padding: 8px 0;
}
.sidebar.is-icon .sub-nav-btn.child {
  margin: 0 0 2px;
  width: 100%;
  padding: 8px 0;
}

.sub-nav-btn.child {
  margin: 0 0 2px 10px;
  width: calc(100% - 10px);
  padding: 7px 10px 7px 22px;
  color: var(--nav-text);
  font-size: 12.5px;
  position: relative;
}

.sub-nav-btn.child.active {
  color: var(--nav-active);
}

.sub-nav-branch {
  position: absolute;
  left: 8px;
  top: -8px;
  width: 12px;
  height: calc(50% + 8px);
  border-left: 1px solid var(--branch);
  border-bottom: 1px solid var(--branch);
  border-bottom-left-radius: 5px;
  pointer-events: none;
}

.sub-nav-btn.child + .sub-nav-btn.child .sub-nav-branch {
  top: calc(-50% - 2px);
  height: calc(100% + 2px);
}

.sub-nav-btn.child.active .sub-nav-branch {
  border-color: var(--branch-active);
}

.main {
  flex: 1;
  min-width: 0;
  overflow: auto;
  background: var(--bg);
}
</style>
