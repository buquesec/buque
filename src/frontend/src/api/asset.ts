import http from './http'

export interface ProjectAsset {
  id: number
  code: string
  name: string
  category?: string | null
  status?: string | null
  phase?: string | null
  buildMethod?: string | null
  startDate?: string | null
  endDate?: string | null
  description?: string | null
  ownerDeptId?: number | null
  ownerDeptName?: string | null
  pmUserId?: number | null
  pmName?: string | null
  techManagerUserId?: number | null
  techManagerName?: string | null
  bizManagerUserId?: number | null
  bizManagerName?: string | null
  appSystemIds?: number[]
  createdAt?: string
  updatedAt?: string
}

export interface AppSystem {
  id: number
  code: string
  name: string
  status?: string | null
  systemType?: string | null
  description?: string | null
  deptId?: number | null
  deptName?: string | null
  bizDeptId?: number | null
  bizDeptName?: string | null
  devDeptId?: number | null
  devDeptName?: string | null
  ownerUserId?: number | null
  ownerName?: string | null
  certLevel?: string | null
  internetFacing?: boolean | null
  subsystemCount?: number
  latestVersion?: string | null
  latestVersionId?: number | null
  versions?: AssetVersion[]
  createdAt?: string
  updatedAt?: string
}

export interface AppSubsystem {
  id: number
  code: string
  name: string
  appSystemId: number
  appSystemName?: string | null
  appSystemCode?: string | null
  deptId?: number | null
  deptName?: string | null
  bizDeptId?: number | null
  bizDeptName?: string | null
  devDeptId?: number | null
  devDeptName?: string | null
  subsystemType?: string | null
  status?: string | null
  ownerUserId?: number | null
  ownerName?: string | null
  aliasNames?: string | null
  internetFacing?: boolean | null
  parentInternetFacing?: boolean | null
  latestVersion?: string | null
  latestVersionId?: number | null
  versions?: AssetVersion[]
  createdAt?: string
  updatedAt?: string
}

export interface AssetVersion {
  id: number
  appSystemId?: number
  appSubsystemId?: number
  version: string
  remark?: string | null
  latest?: boolean
  releasedAt?: string | null
  createdBy?: number | null
  createdAt?: string
}

export function listProjects() {
  return http.get<ProjectAsset[]>('/assets/projects')
}

export function createProject(body: Partial<ProjectAsset>) {
  return http.post<ProjectAsset>('/assets/projects', body)
}

export function updateProject(id: number, body: Partial<ProjectAsset>) {
  return http.put<ProjectAsset>(`/assets/projects/${id}`, body)
}

export function listAppSystems() {
  return http.get<AppSystem[]>('/assets/app-systems')
}

export function createAppSystem(body: Partial<AppSystem>) {
  return http.post<AppSystem>('/assets/app-systems', body)
}

export function updateAppSystem(id: number, body: Partial<AppSystem>) {
  return http.put<AppSystem>(`/assets/app-systems/${id}`, body)
}

export function listAppSubsystems() {
  return http.get<AppSubsystem[]>('/assets/app-subsystems')
}

export interface SourceType {
  id: number
  code: string
  name: string
  sortOrder?: number
  enabled?: boolean
}

export function listSourceTypes() {
  return http.get<SourceType[]>('/source-types')
}

export function createAppSubsystem(body: Partial<AppSubsystem>) {
  return http.post<AppSubsystem>('/assets/app-subsystems', body)
}

export function updateAppSubsystem(id: number, body: Partial<AppSubsystem>) {
  return http.put<AppSubsystem>(`/assets/app-subsystems/${id}`, body)
}

export function listAppSystemVersions(systemId: number) {
  return http.get<AssetVersion[]>(`/assets/app-systems/${systemId}/versions`)
}

export function createAppSystemVersion(
  systemId: number,
  body: { version: string; remark?: string; releasedAt?: string; setLatest?: boolean },
) {
  return http.post<AssetVersion>(`/assets/app-systems/${systemId}/versions`, body)
}

export function updateAppSystemVersion(
  systemId: number,
  versionId: number,
  body: { version?: string; remark?: string; releasedAt?: string },
) {
  return http.put<AssetVersion>(`/assets/app-systems/${systemId}/versions/${versionId}`, body)
}

export function deleteAppSystemVersion(systemId: number, versionId: number) {
  return http.delete(`/assets/app-systems/${systemId}/versions/${versionId}`)
}

export function setAppSystemVersionLatest(systemId: number, versionId: number) {
  return http.post<AssetVersion>(`/assets/app-systems/${systemId}/versions/${versionId}/set-latest`)
}

export function listAppSubsystemVersions(subsystemId: number) {
  return http.get<AssetVersion[]>(`/assets/app-subsystems/${subsystemId}/versions`)
}

export function createAppSubsystemVersion(
  subsystemId: number,
  body: { version: string; remark?: string; releasedAt?: string; setLatest?: boolean },
) {
  return http.post<AssetVersion>(`/assets/app-subsystems/${subsystemId}/versions`, body)
}

export function updateAppSubsystemVersion(
  subsystemId: number,
  versionId: number,
  body: { version?: string; remark?: string; releasedAt?: string },
) {
  return http.put<AssetVersion>(`/assets/app-subsystems/${subsystemId}/versions/${versionId}`, body)
}

export function deleteAppSubsystemVersion(subsystemId: number, versionId: number) {
  return http.delete(`/assets/app-subsystems/${subsystemId}/versions/${versionId}`)
}

export function setAppSubsystemVersionLatest(subsystemId: number, versionId: number) {
  return http.post<AssetVersion>(`/assets/app-subsystems/${subsystemId}/versions/${versionId}/set-latest`)
}

export interface AssetRepo {
  id: number
  repoType: 'GIT' | 'SVN' | string
  repoUrl: string
  branch?: string | null
  username?: string | null
  passwordSet?: boolean
  remark?: string | null
  updatedAt?: string | null
}

export interface AssetRepoBody {
  repoType: string
  repoUrl: string
  branch?: string | null
  username?: string | null
  password?: string | null
  remark?: string | null
}

export function listAppSystemRepos(systemId: number) {
  return http.get<AssetRepo[]>(`/assets/app-systems/${systemId}/repos`)
}

export function createAppSystemRepo(systemId: number, body: AssetRepoBody) {
  return http.post<AssetRepo>(`/assets/app-systems/${systemId}/repos`, body)
}

export function updateAppSystemRepo(systemId: number, repoId: number, body: AssetRepoBody) {
  return http.put<AssetRepo>(`/assets/app-systems/${systemId}/repos/${repoId}`, body)
}

export function deleteAppSystemRepo(systemId: number, repoId: number) {
  return http.delete(`/assets/app-systems/${systemId}/repos/${repoId}`)
}

export function listAppSubsystemRepos(subsystemId: number) {
  return http.get<AssetRepo[]>(`/assets/app-subsystems/${subsystemId}/repos`)
}

export function createAppSubsystemRepo(subsystemId: number, body: AssetRepoBody) {
  return http.post<AssetRepo>(`/assets/app-subsystems/${subsystemId}/repos`, body)
}

export function updateAppSubsystemRepo(subsystemId: number, repoId: number, body: AssetRepoBody) {
  return http.put<AssetRepo>(`/assets/app-subsystems/${subsystemId}/repos/${repoId}`, body)
}

export function deleteAppSubsystemRepo(subsystemId: number, repoId: number) {
  return http.delete(`/assets/app-subsystems/${subsystemId}/repos/${repoId}`)
}

export interface AssetRepoAdminRow extends AssetRepo {
  scopeType: 'APP_SYSTEM' | 'APP_SUBSYSTEM' | string
  scopeId: number
  scopeName?: string | null
  scopeCode?: string | null
  appSystemName?: string | null
}

export function listAssetRepos(params?: { keyword?: string; scopeType?: string; repoType?: string }) {
  return http.get<AssetRepoAdminRow[]>('/assets/repos', { params })
}

export function downloadAssetRepoImportTemplate() {
  return downloadBlob('/assets/repos/import-template', '仓库地址导入模板.xlsx')
}

export function importAssetReposExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/assets/repos/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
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

export function downloadProjectImportTemplate() {
  return downloadBlob('/assets/projects/import-template', '项目资产导入模板.xlsx')
}

export function importProjectsExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/assets/projects/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function downloadAppSystemImportTemplate() {
  return downloadBlob('/assets/app-systems/import-template', '应用系统导入模板.xlsx')
}

export function importAppSystemsExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/assets/app-systems/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function downloadAppSubsystemImportTemplate() {
  return downloadBlob('/assets/app-subsystems/import-template', '系统模块导入模板.xlsx')
}

export function importAppSubsystemsExcel(file: File) {
  const form = new FormData()
  form.append('file', file)
  return http.post<ExcelImportResult>('/assets/app-subsystems/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}
