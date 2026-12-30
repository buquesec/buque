import { computed, ref } from 'vue'
import { listVulnFields, type VulnFieldDef } from '@/api/vuln'
import {
  deleteUserPref,
  getUserPref,
  putUserPref,
  VULN_LIST_COLUMNS_PREF,
  type VulnListColumnsPref,
} from '@/api/pref'

export const TITLE_COL_KEY = 'title'

/** 资产和扫描仓库列。旧列配置没有它们时插入一次；保存后 layoutVersion=1，用户再隐藏就不再插回。 */
export const ASSOC_COL_KEYS = [
  'appSystemName',
  'appSubsystemName',
  'scanRepoUrl',
  'scanRepoBranch',
  'projectName',
] as const

export function insertAssocColumns(keys: string[]): string[] {
  const missing = ASSOC_COL_KEYS.filter((key) => !keys.includes(key))
  if (!missing.length) return keys
  const out = [...keys]
  const titleAt = out.indexOf(TITLE_COL_KEY)
  const idAt = out.indexOf('id')
  const at = titleAt >= 0 ? titleAt + 1 : idAt >= 0 ? idAt + 1 : 0
  out.splice(at, 0, ...missing)
  return out
}

export interface VulnListCol {
  key: string
  label: string
  kind: 'core' | 'catalog'
  required?: boolean
  fieldKey?: string
  width?: string
  minWidth?: string
  tooltip?: boolean
}

export interface VulnListColDraft {
  key: string
  label: string
  required: boolean
  visible: boolean
}

export const CORE_LIST_COLS: VulnListCol[] = [
  { key: 'id', label: '漏洞编号', kind: 'core', width: '210' },
  { key: 'title', label: '标题', kind: 'core', required: true, minWidth: '200', tooltip: true },
  { key: 'appSystemName', label: '应用系统', kind: 'core', minWidth: '140', tooltip: true },
  { key: 'appSubsystemName', label: '所属模块', kind: 'core', minWidth: '140', tooltip: true },
  { key: 'scanRepoUrl', label: '扫描地址', kind: 'core', minWidth: '220', tooltip: true },
  { key: 'scanRepoBranch', label: '分支', kind: 'core', width: '120', tooltip: true },
  { key: 'projectName', label: '所属项目', kind: 'core', minWidth: '140', tooltip: true },
  { key: 'severityLevel', label: '级别', kind: 'core', width: '100' },
  { key: 'vptLevel', label: '处置优先级', kind: 'core', width: '120' },
  { key: 'slaDueAt', label: '处置时限', kind: 'core', width: '140' },
  { key: 'dispositionStatus', label: '处置状态', kind: 'core', width: '220' },
  { key: 'vendorVulnId', label: '第三方编号', kind: 'core', minWidth: '140', tooltip: true },
  { key: 'updatedAt', label: '更新时间', kind: 'core', width: '170', tooltip: true },
]

export function catalogCol(field: VulnFieldDef): VulnListCol {
  return {
    key: `ext.${field.fieldKey}`,
    label: field.label,
    kind: 'catalog',
    fieldKey: field.fieldKey,
    minWidth: '140',
    tooltip: true,
  }
}

export function listVisibleCatalog(fields: VulnFieldDef[]): VulnFieldDef[] {
  return (fields || []).filter((f) => f.enabled !== false && !!f.listVisible)
}

export function buildPool(fields: VulnFieldDef[]): VulnListCol[] {
  return [...CORE_LIST_COLS, ...listVisibleCatalog(fields).map(catalogCol)]
}

export function defaultVisibleKeys(pool: VulnListCol[]): string[] {
  const ext = pool.filter((c) => c.kind === 'catalog').map((c) => c.key)
  return ['id', 'title', 'appSystemName', 'appSubsystemName', 'scanRepoUrl', 'scanRepoBranch', 'projectName', 'severityLevel', 'vptLevel', 'slaDueAt', 'dispositionStatus', 'vendorVulnId', ...ext, 'updatedAt']
}

/** saved === undefined 表示没有个人配置，走默认；已有配置不自动插入新扩展列。 */
export function resolveVisibleKeys(saved: string[] | undefined, pool: VulnListCol[]): string[] {
  const poolSet = new Set(pool.map((c) => c.key))
  const raw = saved === undefined ? defaultVisibleKeys(pool) : saved.filter((k) => poolSet.has(k))
  const out = [...raw]
  if (!out.includes(TITLE_COL_KEY) && poolSet.has(TITLE_COL_KEY)) {
    const idIdx = out.indexOf('id')
    out.splice(idIdx >= 0 ? idIdx + 1 : 0, 0, TITLE_COL_KEY)
  }
  if (!out.includes('vptLevel') && poolSet.has('vptLevel')) {
    const severityIdx = out.indexOf('severityLevel')
    out.splice(severityIdx >= 0 ? severityIdx + 1 : out.length, 0, 'vptLevel')
  }
  if (!out.includes('slaDueAt') && poolSet.has('slaDueAt')) {
    const vptIdx = out.indexOf('vptLevel')
    out.splice(vptIdx >= 0 ? vptIdx + 1 : out.length, 0, 'slaDueAt')
  }
  return out
}

export function buildDraft(saved: string[] | undefined, pool: VulnListCol[]): VulnListColDraft[] {
  const ordered = resolveVisibleKeys(saved, pool)
  const seen = new Set<string>()
  const draft: VulnListColDraft[] = []
  for (const key of ordered) {
    const col = pool.find((c) => c.key === key)
    if (!col || seen.has(key)) continue
    seen.add(key)
    draft.push({ key, label: col.label, required: !!col.required, visible: true })
  }
  for (const col of pool) {
    if (seen.has(col.key)) continue
    draft.push({
      key: col.key,
      label: col.label,
      required: !!col.required,
      visible: false,
    })
  }
  return draft
}

export function keysFromDraft(draft: VulnListColDraft[]): string[] {
  const keys = draft.filter((d) => d.visible || d.required).map((d) => d.key)
  if (!keys.includes(TITLE_COL_KEY)) {
    keys.unshift(TITLE_COL_KEY)
  }
  return keys
}

export function useVulnListColumns() {
  const catalog = ref<VulnFieldDef[]>([])
  const savedKeys = ref<string[] | undefined>(undefined)
  const hasPref = ref(false)

  const pool = computed(() => buildPool(catalog.value))
  const visibleKeys = computed(() =>
    resolveVisibleKeys(hasPref.value ? savedKeys.value || [] : undefined, pool.value),
  )
  const visibleCols = computed(() => {
    const map = new Map(pool.value.map((c) => [c.key, c]))
    return visibleKeys.value.map((k) => map.get(k)).filter((c): c is VulnListCol => !!c)
  })

  async function reload() {
    let fields: VulnFieldDef[] = []
    try {
      const { data } = await listVulnFields()
      fields = data || []
    } catch {
      fields = []
    }
    catalog.value = fields

    try {
      const { data } = await getUserPref<VulnListColumnsPref>(VULN_LIST_COLUMNS_PREF)
      const keys = data?.value?.keys
      const version = Number(data?.value?.layoutVersion ?? 0)
      if (Array.isArray(keys)) {
        hasPref.value = true
        const next = keys.filter((k): k is string => typeof k === 'string')
        if (!Number.isFinite(version) || version < 1) {
          const merged = insertAssocColumns(next)
          savedKeys.value = merged
          try {
            await save(merged)
          } catch {
            savedKeys.value = merged
          }
        } else {
          savedKeys.value = next
        }
      } else {
        hasPref.value = false
        savedKeys.value = undefined
      }
    } catch {
      hasPref.value = false
      savedKeys.value = undefined
    }
  }

  async function save(keys: string[]) {
    const { data } = await putUserPref<VulnListColumnsPref>(VULN_LIST_COLUMNS_PREF, { keys, layoutVersion: 1 })
    const next = data?.value?.keys
    hasPref.value = true
    savedKeys.value = Array.isArray(next) ? next.filter((k): k is string => typeof k === 'string') : keys
  }

  async function reset() {
    await deleteUserPref(VULN_LIST_COLUMNS_PREF)
    hasPref.value = false
    savedKeys.value = undefined
  }

  return {
    catalog,
    pool,
    visibleCols,
    hasPref,
    savedKeys,
    reload,
    save,
    reset,
  }
}
