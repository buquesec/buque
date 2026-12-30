import http from './http'

export interface ScanTask {
  id: number
  taskNo?: string
  name: string
  toolInstanceId?: string
  status: string
  errorMessage?: string
  createdBy?: number
  createdByName?: string
  lastHandledBy?: number
  lastHandledByName?: string
  lastHandledAt?: string
  projectAssetId?: number
  projectAssetName?: string
  appSystemId?: number
  appSystemName?: string
  appSubsystemId?: number
  appSubsystemName?: string
  appSystemVersionId?: number
  appSystemVersion?: string
  appSubsystemVersionId?: number
  appSubsystemVersion?: string
  repoType?: string
  repoUrl?: string
  repoBranch?: string
  repoUsername?: string
  repoPassword?: string
  hasRepoPassword?: boolean
  sonarProjectKey?: string
  scanPhase?: string
  startedAt?: string
  finishedAt?: string
  createdAt?: string
  gateResult?: string | null
  gatePolicyId?: number | null
  gatePolicyIds?: number[] | null
  gatePolicyName?: string | null
  gatePolicyNames?: string[] | null
  gateReason?: string | null
  gateHitCount?: number | null
  gateEvaluatedAt?: string | null
}

export interface ToolType {
  id: number
  code: string
  name: string
  adapterCode: string
  sourceTypeId?: number
}

export interface ToolInstance {
  id: number
  code: string
  name: string
  toolTypeId: number
  toolTypeCode?: string
  adapterCode?: string
  baseUrl?: string
  authConfig?: Record<string, unknown>
  cleansingProfileId?: number
  status: string
  integrationMethod?: string
  syncCursor?: string
  lastSyncedAt?: string
}

export interface SyncPullRequest {
  toolInstanceCode: string
  taskName?: string
  defaultProjectAssetId?: number
  defaultAppSystemId?: number
  defaultAppSubsystemId?: number
  defaultAppSystemVersionId?: number
  defaultAppSubsystemVersionId?: number
  taskConfig?: Record<string, unknown>
  payloads?: Record<string, unknown>[]
}

export interface SyncPullResponse {
  scanTaskId: number
  syncJobId?: number | null
  rawUpserted: number
  inserted: number
  updated: number
  skipped: number
  rejected: number
  asyncAccepted?: boolean
  status?: string
  message?: string
  gateResult?: string | null
  gateReason?: string | null
}

export function listScanTasks(params?: {
  page?: number
  size?: number
  keyword?: string
  status?: string
  toolInstanceId?: string
  createdBy?: number
  projectAssetId?: number
  appSystemId?: number
  appSubsystemId?: number
  createdFrom?: string
  createdTo?: string
  gateResult?: string
  gateFrom?: string
  gateTo?: string
  postureScope?: boolean
}) {
  return http.get<{
    content: ScanTask[]
    totalElements: number
    totalPages: number
    number: number
    size: number
  }>('/scan-tasks', { params })
}

export function getScanTask(id: number) {
  return http.get<ScanTask>(`/scan-tasks/${id}`)
}

export function saveDraftScanTask(body: {
  id?: number
  name?: string
  toolInstanceId?: string | null
  projectAssetId?: number | null
  appSystemId?: number | null
  appSubsystemId?: number | null
  appSystemVersionId?: number | null
  appSubsystemVersionId?: number | null
  repoType?: string | null
  repoUrl?: string | null
  repoBranch?: string | null
  repoUsername?: string | null
  repoPassword?: string | null
  sonarProjectKey?: string | null
}) {
  return http.post<ScanTask>('/scan-tasks/draft', body)
}

export function updateScanTask(id: number, body: {
  name?: string
  toolInstanceId?: string | null
  projectAssetId?: number | null
  appSystemId?: number | null
  appSubsystemId?: number | null
  appSystemVersionId?: number | null
  appSubsystemVersionId?: number | null
  repoType?: string | null
  repoUrl?: string | null
  repoBranch?: string | null
  repoUsername?: string | null
  repoPassword?: string | null
  sonarProjectKey?: string | null
}) {
  return http.put<ScanTask>(`/scan-tasks/${id}`, body)
}

export function rerunScanTask(id: number, body?: {
  username?: string
  password?: string
  repoType?: string
  repoUrl?: string
  repoBranch?: string
  sonarProjectKey?: string
  name?: string
}) {
  return http.post<SyncPullResponse>(`/scan-tasks/${id}/rerun`, body || {})
}

/** 仅同步 Sonar 现有结果，不触发扫描 */
export function syncPullScanTask(id: number) {
  return http.post<SyncPullResponse>(`/scan-tasks/${id}/sync-pull`)
}

export interface ScanTaskFinding {
  id: number
  title?: string
  severityLevel?: string
  vendorVulnId?: string
  cveId?: string
  ingestResult?: string
  vulnerabilityId?: number
  vulnNo?: string
  matchKey?: string
  dispositionStatus?: string
  location?: string
  vulnType?: string
  createdAt?: string
}

export interface ScanTaskPendingItem {
  id: number
  vulnNo?: string
  title?: string
  severityLevel?: string
  dispositionStatus?: string
  vendorVulnId?: string
  cveId?: string
  location?: string
  vulnType?: string
  updatedAt?: string
  regulatory?: boolean
  regulatorySource?: string
  regulatorySourceLabel?: string
  regulatoryNos?: string
  regulatoryId?: number
}

export interface ScanTaskDetail {
  task: ScanTask
  summary: {
    findingCount: number
    currentFindingCount?: number
    pendingTrackCount: number
    baselineHitCount?: number
    whitelistHitCount?: number
    regulatoryHitCount?: number
    inserted: number
    updated: number
    skipped: number
    rejected: number
    autoClosed?: number
    gateResult?: string | null
    gatePolicyId?: number | null
    gatePolicyIds?: number[] | null
    gatePolicyName?: string | null
    gatePolicyNames?: string[] | null
    gateReason?: string | null
    gateHitCount?: number | null
  }
  syncJobs: Array<{
    id: number
    status: string
    insertedCount: number
    updatedCount: number
    skippedCount: number
    rejectedCount: number
    autoClosedCount?: number
    gateResult?: string | null
    gatePolicyId?: number | null
    gatePolicyIds?: number[] | null
    gatePolicyName?: string | null
    gatePolicyNames?: string[] | null
    gateReason?: string | null
    gateHitCount?: number | null
    createdAt?: string
    finishedAt?: string
  }>
  /** 最近一次同步的新增/更新 */
  findings: ScanTaskFinding[]
  /** 任务下全部历史发现 */
  allFindings?: ScanTaskFinding[]
  pendingTrack: ScanTaskPendingItem[]
  /** 本任务关联且当前命中基线的漏洞 */
  baselineHits?: ScanTaskPendingItem[]
  /** 本任务关联且当前有效加白的漏洞 */
  whitelistHits?: ScanTaskPendingItem[]
  /** 本任务关联且命中监管台账的漏洞 */
  regulatoryHits?: ScanTaskPendingItem[]
}

export function getScanTaskDetail(id: number) {
  return http.get<ScanTaskDetail>(`/scan-tasks/${id}/detail`)
}

export function deleteScanTask(id: number) {
  return http.delete(`/scan-tasks/${id}`)
}

export function batchDeleteScanTasks(ids: number[]) {
  return http.post<{ deleted: number }>('/scan-tasks/batch-delete', { ids })
}

export function listToolTypes() {
  return http.get<ToolType[]>('/tool-types')
}

export function listToolInstances() {
  return http.get<ToolInstance[]>('/tool-instances')
}

export function createToolInstance(body: Record<string, unknown>) {
  return http.post<ToolInstance>('/tool-instances', body)
}

export function updateToolInstance(id: number, body: Record<string, unknown>) {
  return http.put<ToolInstance>(`/tool-instances/${id}`, body)
}

export function disableToolInstance(id: number) {
  return http.delete(`/tool-instances/${id}`)
}

export function testToolConnection(id: number) {
  return http.post<{ ok: boolean; message: string; demo?: boolean }>(`/tool-instances/${id}/test-connection`)
}

export function testRepoConnectivity(body: SyncPullRequest) {
  return http.post<{ ok: boolean; message: string }>('/sync/test-repo', body)
}

export interface RemoteProject {
  key: string
  name: string
  qualifier?: string
  visibility?: string
}

export interface AdapterCapability {
  id: string
  name: string
  description?: string
  fixed: boolean
  queryConfigurable: boolean
  httpMethod: string
  path: string
  editableQueryParams: string[]
  defaultQuery: Record<string, unknown>
}

export interface CleansingProfile {
  id: number
  code: string
  name: string
  description?: string
  ruleCount?: number
  rules?: MappingRuleRow[]
  createdAt?: string
  updatedAt?: string
}

/** 转换参数：VALUE_MAP / ARRAY_MAP 的对照表等 */
export interface TransformConfig {
  map?: Record<string, string>
  default?: string | null
  elementPath?: string
  keepUnmapped?: boolean
  caseInsensitive?: boolean
}

export interface MappingRuleRow {
  id?: number
  profileId?: number
  sourcePath: string
  targetField: string
  transform?: string | null
  transformConfig?: TransformConfig
  requiredFlag?: boolean
  sortOrder?: number
}

/** 带中文备注的字段元数据 */
export interface FieldMeta {
  code: string
  label: string
  hint?: string
  group?: string
}

export interface TransformMeta {
  code: string
  label: string
  hint?: string
}

export interface CleansingMeta {
  targetFields: FieldMeta[] | string[]
  transforms: TransformMeta[]
  sourceHints?: FieldMeta[]
  sonarSourceHints?: string[]
  transformConfigSchema?: Record<string, Record<string, string>>
}

export interface SyncPreviewSample {
  raw: Record<string, unknown>
  mapped: Record<string, unknown>
}

export interface SyncPreviewResponse {
  totalPulled: number
  previewCount: number
  samples: SyncPreviewSample[]
}

export function listRemoteProjects(id: number, q?: string) {
  return http.get<RemoteProject[]>(`/tool-instances/${id}/remote-projects`, { params: q ? { q } : {} })
}

export function listRemoteProjectsDraft(body: {
  toolTypeId: number
  baseUrl?: string
  authConfig?: Record<string, unknown>
  q?: string
}) {
  return http.post<RemoteProject[]>('/tool-instances/remote-projects', body)
}

export function listInstanceCapabilities(id: number) {
  return http.get<AdapterCapability[]>(`/tool-instances/${id}/capabilities`)
}

export function listToolTypeCapabilities(toolTypeId: number) {
  return http.get<AdapterCapability[]>(`/tool-types/${toolTypeId}/capabilities`)
}

export function createRemoteProject(id: number, body: { projectKey: string; name?: string }) {
  return http.post<RemoteProject>(`/tool-instances/${id}/create-remote-project`, body)
}

export interface ScannerPackageInfo {
  kind?: string
  scope?: string
  present: boolean
  originalFileName?: string
  version?: string
  notes?: string
  sizeBytes?: number
  uploadedAt?: string
}

export function getScannerPackage() {
  return http.get<ScannerPackageInfo>('/integration/sonar-scanner')
}

export function uploadScannerPackage(file: File, meta?: { version?: string; notes?: string }) {
  const form = new FormData()
  form.append('file', file)
  if (meta?.version) form.append('version', meta.version)
  if (meta?.notes) form.append('notes', meta.notes)
  return http.post<ScannerPackageInfo>('/integration/sonar-scanner', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 600000,
  })
}

export function updateScannerPackageMeta(body: { version?: string; notes?: string }) {
  return http.put<ScannerPackageInfo>('/integration/sonar-scanner/meta', body)
}

export function deleteScannerPackage() {
  return http.delete('/integration/sonar-scanner')
}

export function downloadScannerPackage() {
  return http.get<Blob>('/integration/sonar-scanner/download', {
    responseType: 'blob',
    timeout: 600000,
  })
}

export function listCleansingProfiles() {
  return http.get<CleansingProfile[]>('/cleansing-profiles')
}

export function getCleansingProfile(id: number) {
  return http.get<CleansingProfile>(`/cleansing-profiles/${id}`)
}

export function getCleansingMeta() {
  return http.get<CleansingMeta>('/cleansing-profiles/meta')
}

export function createCleansingProfile(body: Record<string, unknown>) {
  return http.post<CleansingProfile>('/cleansing-profiles', body)
}

export function updateCleansingProfile(id: number, body: Record<string, unknown>) {
  return http.put<CleansingProfile>(`/cleansing-profiles/${id}`, body)
}

export function deleteCleansingProfile(id: number) {
  return http.delete(`/cleansing-profiles/${id}`)
}

export function syncPreview(body: SyncPullRequest, limit = 10) {
  return http.post<SyncPreviewResponse>('/sync/preview', body, { params: { limit } })
}

export function syncPull(body: SyncPullRequest) {
  return http.post<SyncPullResponse>('/sync/pull', body)
}

export function uploadDependencyTrackBom(file: File, params: SyncPullRequest & { scanTaskId?: number }) {
  const form = new FormData()
  form.append('file', file)
  form.append('toolInstanceCode', params.toolInstanceCode)
  if (params.taskName) form.append('taskName', params.taskName)
  if (params.defaultProjectAssetId != null) form.append('defaultProjectAssetId', String(params.defaultProjectAssetId))
  if (params.defaultAppSystemId != null) form.append('defaultAppSystemId', String(params.defaultAppSystemId))
  if (params.defaultAppSubsystemId != null) form.append('defaultAppSubsystemId', String(params.defaultAppSubsystemId))
  if (params.defaultAppSystemVersionId != null) {
    form.append('defaultAppSystemVersionId', String(params.defaultAppSystemVersionId))
  }
  if (params.defaultAppSubsystemVersionId != null) {
    form.append('defaultAppSubsystemVersionId', String(params.defaultAppSubsystemVersionId))
  }
  if (params.scanTaskId != null) form.append('scanTaskId', String(params.scanTaskId))
  return http.post<SyncPullResponse>('/sync/dependency-track/bom', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 180000,
  })
}

export function importSyncFile(
  file: File,
  params: {
    toolInstanceCode: string
    taskName?: string
    defaultProjectAssetId?: number
    defaultAppSystemId?: number
    defaultAppSubsystemId?: number
    defaultAppSystemVersionId?: number
    defaultAppSubsystemVersionId?: number
    taskConfig?: Record<string, unknown>
  },
) {
  const form = new FormData()
  form.append('file', file)
  form.append('toolInstanceCode', params.toolInstanceCode)
  if (params.taskName) form.append('taskName', params.taskName)
  if (params.defaultProjectAssetId != null) form.append('defaultProjectAssetId', String(params.defaultProjectAssetId))
  if (params.defaultAppSystemId != null) form.append('defaultAppSystemId', String(params.defaultAppSystemId))
  if (params.defaultAppSubsystemId != null) form.append('defaultAppSubsystemId', String(params.defaultAppSubsystemId))
  if (params.defaultAppSystemVersionId != null) {
    form.append('defaultAppSystemVersionId', String(params.defaultAppSystemVersionId))
  }
  if (params.defaultAppSubsystemVersionId != null) {
    form.append('defaultAppSubsystemVersionId', String(params.defaultAppSubsystemVersionId))
  }
  return http.post<SyncPullResponse>('/sync/import-file', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function compareScans(
  base: number,
  target: number,
  view = 'both',
  opts: { baseJob?: number; targetJob?: number } = {},
) {
  return http.get('/scan-tasks/compare', {
    params: {
      base,
      target,
      view,
      baseJob: opts.baseJob,
      targetJob: opts.targetJob,
    },
  })
}
