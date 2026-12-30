export type SidebarNavMode = 'icon' | 'text'

const KEY = 'vuln.sidebarNavMode'

/** 没记过或值不对时默认图标。不复用分组折叠的 vuln.sidebarCollapsed。 */
export function readSidebarNavMode(): SidebarNavMode {
  try {
    return localStorage.getItem(KEY) === 'text' ? 'text' : 'icon'
  } catch {
    return 'icon'
  }
}

export function persistSidebarNavMode(mode: SidebarNavMode) {
  try {
    localStorage.setItem(KEY, mode)
  } catch {
    /* 隐私模式写不进去时，本页仍可切换 */
  }
}
