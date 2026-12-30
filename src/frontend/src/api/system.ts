import http, { type PageResult } from './http'

export interface SysUser {
  id: number
  username: string
  displayName: string
  /** 姓名（登录名），后端统一格式 */
  label?: string
  email?: string
  orgUnitId?: number
  status: string
  source?: string
  roleIds?: number[]
}

export interface OrgUnit {
  id: number
  code: string
  name: string
  parentId?: number
  status: string
}

export interface Role {
  id: number
  code: string
  name: string
  description?: string
  memberCount?: number
}

export interface RoleDetail {
  id: number
  code: string
  name: string
  description?: string
  menus: string[]
  scopes: Array<{ scopeType: string; scopeId: number | null }>
  memberIds: number[]
}

export interface MenuItem {
  code: string
  label: string
  type?: 'module' | 'page' | 'button'
  children?: MenuItem[]
}

export interface MeResponse {
  user: SysUser
  roles: string[]
  roleNames?: string[]
  roleIds?: number[]
  menus?: string[]
  dataScope: {
    all: boolean
    projectIds: number[]
    appSystemIds: number[]
    appSubsystemIds: number[]
    orgUnitIds?: number[]
    sourceTypeIds?: number[]
  }
  scopes?: Array<{
    id: number
    roleId: number
    scopeType: string
    scopeId: number | null
  }>
  sessionIdleTimeoutMinutes?: number
  sessionMaxLifetimeMinutes?: number
  sessionExpiresAt?: string
  mustChangePassword?: boolean
  passwordExpiresAt?: string
  passwordPolicyHint?: string
}

export function getMe() {
  return http.get<MeResponse>('/system/me')
}

export function listOrgUnits() {
  return http.get<OrgUnit[]>('/system/org-units')
}

export function listUsers() {
  return http.get<SysUser[]>('/system/users')
}

export function listRoles() {
  return http.get<Role[]>('/system/roles')
}

export function getRoleDetail(id: number) {
  return http.get<RoleDetail>(`/system/roles/${id}`)
}

export function createRole(body: { code: string; name: string; description?: string }) {
  return http.post<Role>('/system/roles', body)
}

export function updateRole(id: number, body: { name: string; description?: string }) {
  return http.put<Role>(`/system/roles/${id}`, body)
}

export function deleteRole(id: number) {
  return http.delete<{ ok: boolean }>(`/system/roles/${id}`)
}

export function saveRoleConfig(
  id: number,
  body: {
    name?: string
    description?: string
    menus?: string[]
    scopes?: Array<{ scopeType: string; scopeId?: number | null }>
    memberIds?: number[]
  },
) {
  return http.put<RoleDetail>(`/system/roles/${id}/config`, body)
}

export function listMenuCatalog() {
  return http.get<MenuItem[]>('/system/menu-catalog')
}

export function createOrgUnit(body: {
  code: string
  name: string
  parentId?: number
  status?: string
}) {
  return http.post<OrgUnit>('/system/org-units', body)
}

export function updateOrgUnit(
  id: number,
  body: {
    name?: string
    parentId?: number | null
    status?: string
  },
) {
  return http.put<OrgUnit>(`/system/org-units/${id}`, body)
}

export function deleteOrgUnit(id: number) {
  return http.delete<{ ok: boolean }>(`/system/org-units/${id}`)
}

export interface ExcelImportResult {
  success: number
  skipped: number
  failed: number
  errors: string[]
}

async function downloadBlob(url: string, filename: string) {
  const res = await http.get(url, { responseType: 'blob' })
  const blob = new Blob([res.data], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  URL.revokeObjectURL(link.href)
}

export function downloadOrgImportTemplate() {
  return downloadBlob('/system/org-units/import-template', '组织架构导入模板.xlsx')
}

export function importOrgUnits(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/system/org-units/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function downloadUserImportTemplate() {
  return downloadBlob('/system/users/import-template', '人员导入模板.xlsx')
}

export function importUsersExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/system/users/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export interface OpLog {
  id: number
  category: string
  level: string
  action: string
  title: string
  detail?: string
  success: boolean
  operatorId?: number
  operatorUsername?: string
  clientIp?: string
  createdAt: string
}

export interface OpLogMetaItem {
  value: string
  label: string
}

export function listOpLogs(params: {
  page?: number
  size?: number
  category?: string
  level?: string
  action?: string
  keyword?: string
}) {
  return http.get<PageResult<OpLog>>('/system/op-logs', { params })
}

export function listOpLogMeta() {
  return http.get<{ categories: OpLogMetaItem[]; levels: OpLogMetaItem[] }>('/system/op-logs/meta')
}

export interface OpsLogFile {
  category: string
  label: string
  month: string
  name: string
  size: number
  updatedAt: string
}

export function listOpsLogFiles() {
  return http.get<OpsLogFile[]>('/system/ops-logs')
}

export async function downloadOpsLogFile(row: OpsLogFile) {
  const res = await http.get('/system/ops-logs/file', {
    params: { category: row.category, month: row.month, name: row.name },
    responseType: 'blob',
  })
  saveBlob(res.data, `${row.label}-${row.name}`)
}

export async function downloadOpsLogPack(category?: string, filename = '运维日志.zip') {
  const res = await http.get('/system/ops-logs/pack', {
    params: category ? { category } : {},
    responseType: 'blob',
    timeout: 120000,
  })
  saveBlob(res.data, filename)
}

function saveBlob(data: BlobPart, filename: string) {
  const blob = new Blob([data])
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  URL.revokeObjectURL(link.href)
}

export function createUser(body: {
  username: string
  displayName: string
  email?: string
  orgUnitId?: number
  status?: string
  roleIds?: number[]
  password?: string
}) {
  return http.post<SysUser>('/system/users', body)
}

export interface OpenIntegration {
  id: number
  name: string
  status: string
  createdAt?: string
}

export interface OpenQueryKeyScope {
  scopeType: string
  scopeId: number
  label?: string
}

export interface OpenQueryKeyRow {
  id: number
  name: string
  prefix: string
  bindType: string
  bindLabel: string
  userId?: number | null
  integrationId?: number | null
  scopeAll?: boolean
  scopes?: OpenQueryKeyScope[]
  status: string
  issuedAt?: string
  plainKey?: string
}

export function listOpenIntegrations() {
  return http.get<OpenIntegration[]>('/system/open-integrations')
}

export function createOpenIntegration(name: string) {
  return http.post<OpenIntegration>('/system/open-integrations', { name })
}

export function listOpenQueryKeys() {
  return http.get<OpenQueryKeyRow[]>('/system/open-query-keys')
}

export function issueUserOpenQueryKey(userId: number) {
  return http.post<OpenQueryKeyRow>(`/system/users/${userId}/open-query-keys`)
}

export function issueIntegrationOpenQueryKey(
  integrationId: number,
  body: {
    scopeAll?: boolean
    projectIds?: number[]
    appSystemIds?: number[]
    appSubsystemIds?: number[]
  },
) {
  return http.post<OpenQueryKeyRow>(`/system/open-integrations/${integrationId}/open-query-keys`, body)
}

export function disableOpenQueryKey(id: number) {
  return http.post<OpenQueryKeyRow>(`/system/open-query-keys/${id}/disable`)
}

export function updateUser(
  id: number,
  body: {
    displayName?: string
    email?: string
    orgUnitId?: number | null
    status?: string
    roleIds?: number[]
    password?: string
    oldPassword?: string
    adminReset?: boolean
  },
) {
  return http.put<SysUser>(`/system/users/${id}`, body)
}

export interface SystemBranding {
  productName: string
  productVersion: string
  productIntro?: string
  logoUrl?: string | null
  licenseStatus?: string
  licenseValid?: boolean
  licenseExpireAt?: string | null
}

export interface SystemConfig extends SystemBranding {
  hasLogo?: boolean
  licenseOrg?: string | null
  licenseExpireAt?: string | null
  licenseStatus?: string
  licenseUpdatedAt?: string | null
  hasLicense?: boolean
  licenseKeyMasked?: string
  updatedAt?: string
  objectStoreOk?: boolean
}

export function getBranding() {
  return http.get<SystemBranding>('/system/branding')
}

export function getSystemConfig() {
  return http.get<SystemConfig>('/system/config')
}

export function updateSystemProductInfo(body: {
  productName: string
  productVersion?: string
  productIntro?: string
}) {
  return http.put<SystemConfig>('/system/config', body)
}

export function uploadSystemLogo(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<SystemConfig>('/system/config/logo', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function importSystemLicense(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<SystemConfig>('/system/config/license', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

/** Unauthenticated import when license is expired/missing (login page). */
export function importPublicLicense(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<SystemBranding>('/system/branding/license', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export interface DedupFieldOption {
  code: string
  label: string
}

export interface DedupRule {
  id: number
  name: string
  enabled: boolean
  priority: number
  matchFields: string[]
  matchMode?: string
  scopeType?: string
  fieldOptions?: DedupFieldOption[]
  updatedAt?: string
}

export function getPrimaryDedupRule() {
  return http.get<DedupRule>('/system/ingest-skip-rules/primary')
}

export function updatePrimaryDedupRule(body: { enabled: boolean; matchFields: string[] }) {
  return http.put<DedupRule>('/system/ingest-skip-rules/primary', body)
}

export interface StatsRefreshPlan {
  lastSuccessAt?: string
  lastSuccessCron?: string
  lastError?: string
}

export interface StatsRefreshConfig {
  postureCron: string
  listCountCron: string
  posture?: StatsRefreshPlan
  listCount?: StatsRefreshPlan
}

export function getStatsRefresh() {
  return http.get<StatsRefreshConfig>('/system/stats-refresh')
}

export function updateStatsRefresh(body: { postureCron: string; listCountCron: string }) {
  return http.put<StatsRefreshConfig>('/system/stats-refresh', body)
}

export interface AutoCloseRule {
  id: number
  enabled: boolean
  matchFields: string[]
  fieldOptions?: DedupFieldOption[]
  updatedAt?: string
}

export function getAutoCloseRule() {
  return http.get<AutoCloseRule>('/system/vuln-auto-close-rule')
}

export function updateAutoCloseRule(body: { enabled: boolean; matchFields: string[] }) {
  return http.put<AutoCloseRule>('/system/vuln-auto-close-rule', body)
}

export interface RegulatoryMatchRule {
  id: number
  enabled: boolean
  matchFields: string[]
  fieldOptions?: DedupFieldOption[]
  rematch?: { added?: number; removed?: number }
  updatedAt?: string
}

export function getRegulatoryMatchRule() {
  return http.get<RegulatoryMatchRule>('/system/regulatory-match-rule')
}

export function updateRegulatoryMatchRule(body: { enabled: boolean; matchFields: string[] }) {
  return http.put<RegulatoryMatchRule>('/system/regulatory-match-rule', body, { timeout: 120000 })
}

export interface VptModelConfig {
  cvssMultiplier: number
  cvssCap: number
  severityCritical: number
  severityHigh: number
  severityMedium: number
  severityLow: number
  exposurePublic: number
  exposureInternal: number
  certLevel4: number
  certLevel3: number
  certLevel2: number
  certLevel1: number
  certOther: number
  regulatoryHit: number
  epssMultiplier: number
  epssCap: number
  scoreCap: number
  levelP0: number
  levelP1: number
  levelP2: number
  kevFloorScore: number
  kevExposedFloorScore: number
  scheduleEnabled?: boolean
  scheduleCycle?: 'DAILY' | 'WEEKLY'
  scheduleHour?: number
  scheduleMinute?: number
  scheduleWeekday?: number
  whitelistSoonDays?: number
  whitelistSoonPoints?: number
  slaPushEnabled?: boolean
  slaP0Days?: number
  slaP1Days?: number
  slaP2Days?: number
  slaP3Days?: number
  epssUrl?: string
  kevUrl?: string
  epssFileName?: string
  epssImportedAt?: string
  epssUpdatedCount?: number
  kevFileName?: string
  kevImportedAt?: string
  kevCount?: number
  updatedAt?: string
  message?: string
}

export function getVptModel() {
  return http.get<VptModelConfig>('/vpt/model')
}

export function updateVptModel(body: VptModelConfig) {
  return http.put<VptModelConfig>('/vpt/model', body)
}

export interface PlatformVulnType {
  id?: number
  code: string
  name: string
  sortOrder?: number
  enabled?: boolean
  builtIn?: boolean
  usedByVulns?: number
  usedByTools?: number
}

export interface ToolTypeMap {
  id: number
  code: string
  name: string
  adapterCode?: string
  sourceTypeId?: number | null
}

export interface SourceTypeCatalog {
  items: PlatformVulnType[]
  toolMaps: ToolTypeMap[]
  importHint?: string
}

export function getSourceTypeCatalog() {
  return http.get<SourceTypeCatalog>('/system/source-types')
}

export function saveSourceTypeCatalog(body: { items: PlatformVulnType[]; toolMaps: ToolTypeMap[] }) {
  return http.put<SourceTypeCatalog>('/system/source-types', body)
}

export interface GateFailRule {
  type?: string
  severities?: string[]
  value?: string
  gt: number
}

export interface TaskGatePolicy {
  id: number
  name: string
  enabled: boolean
  scopeType?: string | null
  scopeId?: number | null
  scopeName?: string
  repoUrl?: string | null
  repoBranch?: string | null
  effectiveFrom?: string | null
  effectiveTo?: string | null
  countScope: string
  honorBaseline: boolean
  honorWhitelist: boolean
  failCombine?: string
  failRules: GateFailRule[]
  triggerCount?: number
  createdAt?: string
  updatedAt?: string
}

export interface TaskGateTriggerLog {
  id: number
  policyId: number
  scanTaskId?: number | null
  syncJobId?: number | null
  taskName?: string | null
  triggeredAt: string
  result: string
  reason?: string | null
  hitCount: number
  countScope?: string | null
}

export function listTaskGatePolicies() {
  return http.get<TaskGatePolicy[]>('/system/task-gate-policies')
}

export function createTaskGatePolicy(body: Partial<TaskGatePolicy>) {
  return http.post<TaskGatePolicy>('/system/task-gate-policies', body)
}

export function updateTaskGatePolicy(id: number, body: Partial<TaskGatePolicy>) {
  return http.put<TaskGatePolicy>(`/system/task-gate-policies/${id}`, body)
}

export function deleteTaskGatePolicy(id: number) {
  return http.delete<{ ok: boolean }>(`/system/task-gate-policies/${id}`)
}

export function listTaskGateTriggers(
  id: number,
  params?: { page?: number; size?: number; keyword?: string; from?: string; to?: string },
) {
  return http.get<PageResult<TaskGateTriggerLog>>(`/system/task-gate-policies/${id}/triggers`, {
    params,
  })
}

export interface PasswordPolicy {
  id: number
  minLength: number
  requireUpper: boolean
  requireLower: boolean
  requireDigit: boolean
  requireSpecial: boolean
  idleTimeoutMinutes: number
  maxLifetimeMinutes: number
  passwordExpireDays: number
  hint?: string
  updatedAt?: string
}

export function getPasswordPolicy() {
  return http.get<PasswordPolicy>('/system/password-policy')
}

export function updatePasswordPolicy(body: Omit<PasswordPolicy, 'id' | 'hint' | 'updatedAt'>) {
  return http.put<PasswordPolicy>('/system/password-policy', body)
}

export type { VulnFieldDef } from './vuln'

export interface CoreVulnField {
  code: string
  label: string
  hint?: string
  storage?: string
  group?: string
}

export function listVulnFieldCatalog() {
  return http.get<{ coreFields: CoreVulnField[]; fields: import('./vuln').VulnFieldDef[] }>(
    '/system/vuln-fields',
  )
}

export function createVulnFieldDef(body: Partial<import('./vuln').VulnFieldDef>) {
  return http.post<import('./vuln').VulnFieldDef>('/system/vuln-fields', body)
}

export function updateVulnFieldDef(id: number, body: Partial<import('./vuln').VulnFieldDef>) {
  return http.put<import('./vuln').VulnFieldDef>(`/system/vuln-fields/${id}`, body)
}

export function deleteVulnFieldDef(id: number) {
  return http.delete<{ ok: boolean }>(`/system/vuln-fields/${id}`)
}

export interface PlatformUpdatePack {
  id: number
  kind: string
  originalFilename: string
  toVersion: string
  fromVersionMin?: string
  status: string
  sha256?: string
  sizeBytes?: number
  verifyMessage?: string
  applyCommand?: string
  errorMessage?: string
  appliedAt?: string
  createdAt?: string
  hasFrontend?: boolean
  hasJar?: boolean
  launched?: boolean
}

export interface PlatformUpdateOverview {
  productVersion: string
  hmacConfigured: boolean
  applyScript?: string | null
  applyScriptPresent: boolean
  installRoot: string
  healthUrl: string
  packs: PlatformUpdatePack[]
}

export function getPlatformUpdates() {
  return http.get<PlatformUpdateOverview>('/system/updates')
}

export function uploadPlatformUpdate(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<PlatformUpdatePack>('/system/updates', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 600000,
  })
}

export function applyPlatformUpdate(id: number) {
  return http.post<PlatformUpdatePack>(`/system/updates/${id}/apply`)
}

