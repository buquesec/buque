<template>
  <div class="page">
    <div class="page-topbar">
      <h1>工具实例</h1>
      <el-button v-if="can('discovery.tools.edit')" type="primary" @click="openCreate">新建实例</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-table :data="rows" stripe border>
        <el-table-column prop="code" label="编码" width="140" />
        <el-table-column prop="name" label="名称" min-width="160" />
        <el-table-column prop="toolTypeCode" label="工具类型" width="120" />
        <el-table-column prop="adapterCode" label="适配器" width="120" />
        <el-table-column prop="integrationMethod" label="集成方式" width="120" />
        <el-table-column prop="status" label="状态" width="90" />
        <el-table-column prop="baseUrl" label="地址" min-width="180" show-overflow-tooltip />
        <el-table-column label="最近同步" width="170">
          <template #default="{ row }">{{ formatDateTime(row.lastSyncedAt) }}</template>
        </el-table-column>
        <el-table-column
          v-if="can('discovery.tools.test') || can('discovery.tools.edit')"
          label="操作"
          :width="36 + ((can('discovery.tools.test') ? 1 : 0) + (can('discovery.tools.edit') ? 2 : 0)) * 28"
          fixed="right"
        >
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp v-if="can('discovery.tools.test')" tip="试连接" :icon="Connection" @click="test(row)" />
              <RowOp v-if="can('discovery.tools.edit')" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
              <RowOp
                v-if="can('discovery.tools.edit')"
                :tip="row.status === 'ACTIVE' ? '停用' : '当前状态不能停用'"
                :icon="CircleClose"
                type="danger"
                :disabled="row.status !== 'ACTIVE'"
                @click="disable(row)"
              />
            </div>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-dialog v-model="dlg" :title="form.id ? '编辑工具实例' : '新建工具实例'" width="780px" destroy-on-close>
      <el-form label-width="130px">
        <el-form-item label="编码" required>
          <el-input v-model="form.code" :disabled="!!form.id" placeholder="如 sonar-prod" />
        </el-form-item>
        <el-form-item label="名称" required>
          <el-input v-model="form.name" />
        </el-form-item>
        <el-form-item label="工具类型" required>
          <el-select v-model="form.toolTypeId" style="width: 100%" :disabled="!!form.id" @change="onToolTypeChange">
            <el-option v-for="t in toolTypes" :key="t.id" :label="`${t.name} (${t.code})`" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="集成方式">
          <el-select v-model="form.integrationMethod" style="width: 100%">
            <el-option label="API 拉取" value="API_PULL" />
            <el-option label="文件导入" value="FILE_IMPORT" />
            <el-option label="Webhook" value="WEBHOOK" />
            <el-option label="CI/CD" value="CICD" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="form.status" style="width: 100%">
            <el-option label="ACTIVE" value="ACTIVE" />
            <el-option label="DISABLED" value="DISABLED" />
          </el-select>
        </el-form-item>

        <template v-if="isSonar">
          <el-tabs v-model="sonarTab">
            <el-tab-pane label="集成配置" name="basic">
              <el-form-item label="Base URL" required>
                <el-input v-model="form.baseUrl" placeholder="http://sonarqube:9000" />
              </el-form-item>
              <el-form-item label="Token">
                <el-input
                  v-model="sonarToken"
                  type="password"
                  show-password
                  placeholder="User Token；已保存时留空表示不修改"
                />
              </el-form-item>
              <el-form-item label="默认分支">
                <el-input v-model="sonarBranch" placeholder="可选，如 main" clearable />
              </el-form-item>
              <el-form-item label="仓库账号">
                <el-input v-model="repoUsername" clearable placeholder="Git / SVN 克隆用，公开仓库可留空" />
              </el-form-item>
              <el-form-item label="仓库密码">
                <el-input
                  v-model="repoPassword"
                  type="password"
                  show-password
                  clearable
                  placeholder="已保存时留空表示不修改"
                />
              </el-form-item>
              <el-form-item label="内置 Scanner">
                <div class="scanner-box">
                  <div v-if="scannerPkg.present" class="scanner-info">
                    <div><strong>当前包：</strong>{{ scannerPkg.originalFileName || '已上传' }}
                      <el-tag size="small" type="success" style="margin-left: 8px">平台内置</el-tag>
                    </div>
                    <div v-if="scannerPkg.version">版本：{{ scannerPkg.version }}</div>
                    <div v-if="scannerPkg.sizeBytes != null">大小：{{ formatSize(scannerPkg.sizeBytes) }}</div>
                    <div v-if="scannerPkg.uploadedAt">上传时间：{{ formatDateTime(scannerPkg.uploadedAt) }}</div>
                  </div>
                  <div v-else class="hint">尚未上传</div>
                  <div class="scanner-actions">
                    <el-upload
                      :show-file-list="false"
                      :disabled="!can('discovery.tools.edit') || uploadingPkg"
                      :http-request="onUploadScanner"
                      accept=".zip,.gz,.tgz,.tar.gz"
                    >
                      <el-button type="primary" :loading="uploadingPkg">
                        {{ scannerPkg.present ? '更换客户端' : '上传客户端' }}
                      </el-button>
                    </el-upload>
                    <el-button
                      :disabled="!scannerPkg.present"
                      :loading="downloadingPkg"
                      @click="onDownloadScanner"
                    >下载到本地</el-button>
                    <el-button
                      v-if="can('discovery.tools.edit') && scannerPkg.present"
                      type="danger"
                      plain
                      @click="onDeleteScanner"
                    >删除</el-button>
                  </div>
                  <el-form-item label="版本号" label-width="70px" style="margin-top: 10px; margin-bottom: 8px">
                    <el-input v-model="scannerVersion" placeholder="可选，上传时会尝试从文件名识别" />
                  </el-form-item>
                  <el-form-item label="使用说明" label-width="70px" style="margin-bottom: 0">
                    <el-input
                      v-model="scannerNotes"
                      type="textarea"
                      :rows="2"
                      placeholder="下载解压后在本机/Jenkins 执行扫描的说明"
                    />
                  </el-form-item>
                </div>
              </el-form-item>
            </el-tab-pane>

            <el-tab-pane label="接口能力" name="caps">
              <el-alert type="info" :closable="false" show-icon title="下列能力由 Adapter 预置，不可修改" />
              <el-table :data="capabilities" size="small" border style="margin-top: 12px">
                <el-table-column prop="name" label="能力" width="120" />
                <el-table-column label="接口" min-width="200">
                  <template #default="{ row }">{{ row.httpMethod }} {{ row.path }}</template>
                </el-table-column>
                <el-table-column label="类型" width="100">
                  <template #default="{ row }">
                    <el-tag size="small" :type="row.fixed ? 'info' : 'success'">
                      {{ row.fixed ? '系统预置' : '查询可配' }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="description" label="说明" min-width="180" show-overflow-tooltip />
              </el-table>
            </el-tab-pane>

            <el-tab-pane label="查询与清洗" name="query">
              <el-form-item label="Issue 类型">
                <el-checkbox-group v-model="queryTypes">
                  <el-checkbox label="VULNERABILITY">VULNERABILITY（安全）</el-checkbox>
                  <el-checkbox label="BUG">BUG</el-checkbox>
                  <el-checkbox label="CODE_SMELL">CODE_SMELL</el-checkbox>
                </el-checkbox-group>
              </el-form-item>
              <el-form-item label="含 Hotspot">
                <el-switch v-model="includeHotspots" />
              </el-form-item>
              <el-form-item label="Issue 状态">
                <el-select v-model="queryStatuses" multiple style="width: 100%">
                  <el-option label="OPEN" value="OPEN" />
                  <el-option label="CONFIRMED" value="CONFIRMED" />
                  <el-option label="REOPENED" value="REOPENED" />
                </el-select>
              </el-form-item>
              <el-form-item label="Hotspot 状态">
                <el-select v-model="hotspotStatuses" multiple style="width: 100%">
                  <el-option label="TO_REVIEW" value="TO_REVIEW" />
                  <el-option label="REVIEWED" value="REVIEWED" />
                </el-select>
              </el-form-item>
              <el-form-item label="同步级别">
                <el-select v-model="querySeverities" multiple style="width: 100%" placeholder="选择要同步的漏洞级别">
                  <el-option label="超危 CRITICAL" value="CRITICAL" />
                  <el-option label="高危 HIGH" value="HIGH" />
                  <el-option label="中危 MEDIUM" value="MEDIUM" />
                  <el-option label="低危 LOW" value="LOW" />
                </el-select>
              </el-form-item>
              <el-form-item label="清洗配置" required>
                <el-select v-model="form.cleansingProfileId" style="width: 100%" filterable>
                  <el-option
                    v-for="p in cleansingProfiles"
                    :key="p.id"
                    :label="`${p.name} (${p.code})`"
                    :value="p.id"
                  />
                </el-select>
                <div class="hint">
                  <router-link to="/discovery/cleansing">去配置映射规则</router-link>
                </div>
              </el-form-item>
              <el-form-item v-if="form.id" label="试同步预览">
                  <el-button :loading="previewing" @click="runPreview">预览映射（最多 10 条，不入库）</el-button>
              </el-form-item>
              <el-table v-if="previewRows.length" :data="previewRows" size="small" border max-height="260">
                <el-table-column prop="title" label="标题" min-width="160" show-overflow-tooltip />
                <el-table-column prop="severityLevel" label="等级" width="90" />
                <el-table-column prop="vulnType" label="类型" width="120" />
                <el-table-column prop="appSubsystemId" label="系统模块ID" width="90" />
                <el-table-column prop="externalId" label="externalId" min-width="160" show-overflow-tooltip />
              </el-table>
              <el-form-item label="高级 JSON">
                <el-input v-model="authJson" type="textarea" :rows="4" :placeholder="authPlaceholder" />
              </el-form-item>
            </el-tab-pane>
          </el-tabs>
        </template>

        <template v-else-if="isDependencyTrack">
          <el-form-item label="Base URL" required>
            <el-input v-model="form.baseUrl" placeholder="http://127.0.0.1:8090" />
          </el-form-item>
          <el-form-item label="API Key" required>
            <el-input
              v-model="dtApiKey"
              type="password"
              show-password
              placeholder="X-Api-Key；已保存时留空表示不修改"
            />
          </el-form-item>
          <el-alert
            type="info"
            :closable="false"
            show-icon
            title="按系统模块名称、编码及版本，在 Dependency-Track 中查找项目并拉取漏洞。"
          />
          <el-form-item label="接口能力" style="margin-top: 12px">
            <el-table :data="capabilities" size="small" border>
              <el-table-column prop="name" label="能力" width="140" />
              <el-table-column label="接口" min-width="220">
                <template #default="{ row }">{{ row.httpMethod }} {{ row.path }}</template>
              </el-table-column>
              <el-table-column prop="description" label="说明" min-width="180" show-overflow-tooltip />
            </el-table>
          </el-form-item>
          <el-form-item label="清洗配置" required>
            <el-select v-model="form.cleansingProfileId" style="width: 100%" filterable>
              <el-option
                v-for="p in cleansingProfiles"
                :key="p.id"
                :label="`${p.name} (${p.code})`"
                :value="p.id"
              />
            </el-select>
            <div class="hint">
              <router-link to="/discovery/cleansing">去配置映射规则</router-link>
            </div>
          </el-form-item>
        </template>

        <template v-else>
          <el-form-item label="Base URL">
            <el-input v-model="form.baseUrl" placeholder="https://..." />
          </el-form-item>
          <el-form-item label="清洗配置">
            <el-select v-model="form.cleansingProfileId" style="width: 100%" filterable>
              <el-option
                v-for="p in cleansingProfiles"
                :key="p.id"
                :label="`${p.name} (${p.code})`"
                :value="p.id"
              />
            </el-select>
          </el-form-item>
          <el-form-item label="连接参数 JSON">
            <el-input v-model="authJson" type="textarea" :rows="6" :placeholder="authPlaceholder" />
          </el-form-item>
        </template>
      </el-form>
      <template #footer>
        <el-button @click="dlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CircleClose, Connection, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createToolInstance,
  deleteScannerPackage,
  disableToolInstance,
  downloadScannerPackage,
  getScannerPackage,
  listCleansingProfiles,
  listInstanceCapabilities,
  listToolInstances,
  listToolTypeCapabilities,
  listToolTypes,
  syncPreview,
  testToolConnection,
  updateScannerPackageMeta,
  updateToolInstance,
  uploadScannerPackage,
  type AdapterCapability,
  type CleansingProfile,
  type ScannerPackageInfo,
  type ToolInstance,
  type ToolType,
} from '@/api/discovery'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'
import type { UploadRequestOptions } from 'element-plus'

const { can } = usePermission()
const loading = ref(false)
const saving = ref(false)
const uploadingPkg = ref(false)
const downloadingPkg = ref(false)
const previewing = ref(false)
const rows = ref<ToolInstance[]>([])
const toolTypes = ref<ToolType[]>([])
const cleansingProfiles = ref<CleansingProfile[]>([])
const capabilities = ref<AdapterCapability[]>([])
const dlg = ref(false)
const sonarTab = ref('basic')
const authJson = ref('{}')
const sonarToken = ref('')
const sonarBranch = ref('')
const repoUsername = ref('')
const repoPassword = ref('')
const scannerVersion = ref('')
const scannerNotes = ref('')
const scannerPkg = ref<ScannerPackageInfo>({
  present: false,
})
const queryTypes = ref<string[]>(['VULNERABILITY'])
const includeHotspots = ref(true)
const queryStatuses = ref<string[]>(['OPEN', 'CONFIRMED', 'REOPENED'])
const hotspotStatuses = ref<string[]>(['TO_REVIEW'])
const querySeverities = ref<string[]>(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'])
const previewRows = ref<Record<string, unknown>[]>([])

const form = reactive({
  id: 0 as number,
  code: '',
  name: '',
  toolTypeId: undefined as number | undefined,
  baseUrl: '',
  cleansingProfileId: 1 as number | undefined,
  integrationMethod: 'API_PULL',
  status: 'ACTIVE',
})

const selectedType = computed(() => toolTypes.value.find((t) => t.id === form.toolTypeId))
const isSonar = computed(() => selectedType.value?.adapterCode === 'sonarqube')
const isDependencyTrack = computed(() => selectedType.value?.adapterCode === 'dependency-track')
const dtApiKey = ref('')
const authPlaceholder = computed(() =>
  isSonar.value
    ? '{"token":"...","queryOverrides":{}}'
    : isDependencyTrack.value
      ? '{"apiKey":"..."}'
      : '{"token":"..."} 或 {"apiKey":"..."}',
)

function formatSize(n: number) {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

function resetScannerPkg() {
  scannerPkg.value = { present: false }
}

async function loadScannerPkg() {
  try {
    const { data } = await getScannerPackage()
    scannerPkg.value = data
    if (data.version) scannerVersion.value = String(data.version)
    if (data.notes != null) scannerNotes.value = String(data.notes)
  } catch {
    resetScannerPkg()
  }
}

async function load() {
  loading.value = true
  try {
    const [a, b, c] = await Promise.all([listToolInstances(), listToolTypes(), listCleansingProfiles()])
    rows.value = a.data
    toolTypes.value = b.data
    cleansingProfiles.value = c.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function parseAuth(): Record<string, unknown> {
  return JSON.parse(authJson.value || '{}') as Record<string, unknown>
}

function applySonarFieldsFromAuth(auth: Record<string, unknown>) {
  const token = auth.token
  sonarToken.value = token && String(token) !== '******' ? String(token) : ''
  sonarBranch.value = auth.branch != null ? String(auth.branch) : ''
  repoUsername.value = auth.repoUsername != null ? String(auth.repoUsername) : ''
  repoPassword.value = ''

  const qo = (auth.queryOverrides && typeof auth.queryOverrides === 'object'
    ? auth.queryOverrides
    : {}) as Record<string, unknown>
  const pullIssues = (qo.pullIssues && typeof qo.pullIssues === 'object' ? qo.pullIssues : {}) as Record<string, unknown>
  const pullHotspots = (qo.pullHotspots && typeof qo.pullHotspots === 'object' ? qo.pullHotspots : {}) as Record<
    string,
    unknown
  >

  if (Array.isArray(pullIssues.types) && pullIssues.types.length) {
    queryTypes.value = pullIssues.types.map(String)
  } else if (typeof auth.issueTypes === 'string' && auth.issueTypes.trim()) {
    queryTypes.value = String(auth.issueTypes)
      .split(',')
      .map((s) => s.trim())
      .filter((t) => t && t !== 'SECURITY_HOTSPOT' && t !== 'HOTSPOT')
  } else {
    queryTypes.value = ['VULNERABILITY']
  }
  includeHotspots.value = pullIssues.includeHotspots !== false
  if (Array.isArray(pullIssues.statuses) && pullIssues.statuses.length) {
    queryStatuses.value = pullIssues.statuses.map(String)
  } else {
    queryStatuses.value = ['OPEN', 'CONFIRMED', 'REOPENED']
  }
  const hs = pullHotspots.status ?? pullHotspots.statuses
  if (Array.isArray(hs) && hs.length) {
    hotspotStatuses.value = hs.map(String)
  } else {
    hotspotStatuses.value = ['TO_REVIEW']
  }
  const sev = pullIssues.severities ?? pullHotspots.severities
  if (Array.isArray(sev) && sev.length) {
    querySeverities.value = sev.map(String)
  } else {
    querySeverities.value = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  }
}

function mergeSonarIntoAuth(base: Record<string, unknown>): Record<string, unknown> {
  const auth = { ...base }
  delete auth.demo
  if (sonarToken.value.trim()) {
    auth.token = sonarToken.value.trim()
  }
  if (sonarBranch.value.trim()) {
    auth.branch = sonarBranch.value.trim()
  } else {
    delete auth.branch
  }
  auth.repoUsername = repoUsername.value.trim()
  if (repoPassword.value.trim()) {
    auth.repoPassword = repoPassword.value.trim()
  }
  // 项目范围改由扫描任务指定，工具实例不再维护 projectKeys
  delete auth.projectKeys
  // Scanner 为平台内置，不写入实例 auth_config
  delete auth.scanner

  auth.queryOverrides = {
    pullIssues: {
      types: [...queryTypes.value],
      statuses: [...queryStatuses.value],
      severities: querySeverities.value.length
        ? [...querySeverities.value]
        : ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
      includeHotspots: includeHotspots.value,
    },
    pullHotspots: {
      status: [...hotspotStatuses.value],
      severities: querySeverities.value.length
        ? [...querySeverities.value]
        : ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
    },
  }
  delete auth.issueTypes
  return auth
}

async function loadCapabilities() {
  capabilities.value = []
  try {
    if (form.id) {
      const { data } = await listInstanceCapabilities(form.id)
      capabilities.value = data
    } else if (form.toolTypeId) {
      const { data } = await listToolTypeCapabilities(form.toolTypeId)
      capabilities.value = data
    }
  } catch {
    /* ignore for non-sonar */
  }
}

async function onToolTypeChange() {
  await loadCapabilities()
  if (isSonar.value) {
    applySonarFieldsFromAuth(parseAuthSafe())
  }
  if (isDependencyTrack.value) {
    form.integrationMethod = 'API_PULL'
    if (!form.baseUrl.trim()) {
      form.baseUrl = 'http://127.0.0.1:8090'
    }
    const profile = cleansingProfiles.value.find((p) => p.code === 'DT_DEFAULT')
    if (profile) form.cleansingProfileId = profile.id
    const auth = parseAuthSafe()
    const key = auth.apiKey
    dtApiKey.value = key != null && String(key) !== '' && String(key) !== '******' ? String(key) : ''
  }
}

function parseAuthSafe(): Record<string, unknown> {
  try {
    return parseAuth()
  } catch {
    return {}
  }
}

function openCreate() {
  form.id = 0
  form.code = ''
  form.name = ''
  form.toolTypeId = toolTypes.value[0]?.id
  form.baseUrl = ''
  form.cleansingProfileId = cleansingProfiles.value.find((p) => p.code === 'SONAR_DEFAULT')?.id ?? 1
  form.integrationMethod = 'API_PULL'
  form.status = 'ACTIVE'
  authJson.value = '{}'
  sonarTab.value = 'basic'
  previewRows.value = []
  applySonarFieldsFromAuth({})
  dlg.value = true
  loadCapabilities()
  loadScannerPkg()
}

function openEdit(row: ToolInstance) {
  form.id = row.id
  form.code = row.code
  form.name = row.name
  form.toolTypeId = row.toolTypeId
  form.baseUrl = row.baseUrl || ''
  form.cleansingProfileId = row.cleansingProfileId
  form.integrationMethod = row.integrationMethod || 'API_PULL'
  form.status = row.status
  const auth = row.authConfig || {}
  authJson.value = JSON.stringify(auth, null, 2)
  applySonarFieldsFromAuth(auth)
  const key = auth.apiKey
  dtApiKey.value = key != null && String(key) !== '' && String(key) !== '******' ? String(key) : ''
  sonarTab.value = 'basic'
  previewRows.value = []
  dlg.value = true
  loadCapabilities()
  loadScannerPkg()
}

async function onUploadScanner(opt: UploadRequestOptions) {
  uploadingPkg.value = true
  try {
    const { data } = await uploadScannerPackage(opt.file as File, {
      version: scannerVersion.value.trim() || undefined,
      notes: scannerNotes.value.trim() || undefined,
    })
    scannerPkg.value = data
    if (data.version) scannerVersion.value = String(data.version)
    ElMessage.success('已上传')
    opt.onSuccess?.(data as never)
  } catch (e) {
    ElMessage.error((e as Error).message)
    opt.onError?.(e as never)
  } finally {
    uploadingPkg.value = false
  }
}

async function onDownloadScanner() {
  if (!scannerPkg.value.present) return
  downloadingPkg.value = true
  try {
    const { data } = await downloadScannerPackage()
    const name = scannerPkg.value.originalFileName || 'sonar-scanner.zip'
    const url = URL.createObjectURL(data)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    downloadingPkg.value = false
  }
}

async function onDeleteScanner() {
  await ElMessageBox.confirm('删除平台内置 Scanner 客户端？', '确认')
  try {
    await deleteScannerPackage()
    scannerVersion.value = ''
    scannerNotes.value = ''
    await loadScannerPkg()
    ElMessage.success('已删除')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function runPreview() {
  if (!form.id) return
  previewing.value = true
  previewRows.value = []
  try {
    const { data } = await syncPreview({ toolInstanceCode: form.code, taskName: 'preview' }, 10)
    previewRows.value = data.samples.map((s) => s.mapped)
    ElMessage.success(`预览 ${data.previewCount}/${data.totalPulled} 条（未入库）`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    previewing.value = false
  }
}

async function save() {
  if (!form.code.trim() || !form.name.trim() || !form.toolTypeId) {
    ElMessage.warning('请填写编码、名称与工具类型')
    return
  }
  let authConfig: Record<string, unknown> = {}
  try {
    authConfig = parseAuth()
  } catch {
    ElMessage.warning('连接参数必须是合法 JSON')
    return
  }
  if (isSonar.value) {
    authConfig = mergeSonarIntoAuth(authConfig)
    if (!form.id && !sonarToken.value.trim()) {
      ElMessage.warning('SonarQube 请填写 Token')
      return
    }
    if (!queryTypes.value.length && !includeHotspots.value) {
      ElMessage.warning('请至少选择一种 Issue 类型或开启 Hotspot')
      return
    }
  }
  if (isDependencyTrack.value) {
    if (!form.baseUrl.trim()) {
      ElMessage.warning('请填写 Dependency-Track 地址')
      return
    }
    if (!form.id && !dtApiKey.value.trim()) {
      ElMessage.warning('请填写 API Key')
      return
    }
    if (dtApiKey.value.trim()) {
      authConfig.apiKey = dtApiKey.value.trim()
    } else if (form.id) {
      authConfig.apiKey = '******'
    }
    form.integrationMethod = 'API_PULL'
  }
  saving.value = true
  try {
    const body = {
      code: form.code.trim(),
      name: form.name.trim(),
      toolTypeId: form.toolTypeId,
      baseUrl: form.baseUrl || null,
      cleansingProfileId: form.cleansingProfileId,
      integrationMethod: form.integrationMethod,
      status: form.status,
      authConfig,
    }
    if (form.id) {
      await updateToolInstance(form.id, body)
      if (isSonar.value) {
        await updateScannerPackageMeta({
          version: scannerVersion.value,
          notes: scannerNotes.value,
        })
      }
    } else {
      await createToolInstance(body)
      if (isSonar.value && (scannerVersion.value.trim() || scannerNotes.value.trim())) {
        await updateScannerPackageMeta({
          version: scannerVersion.value,
          notes: scannerNotes.value,
        })
      }
    }
    ElMessage.success('已保存')
    dlg.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function test(row: ToolInstance) {
  try {
    const { data } = await testToolConnection(row.id)
    if (data.demo) {
      ElMessage.warning(data.message || '演示配置未连接真实服务')
    } else {
      ElMessage.success(data.message || '连接正常')
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function disable(row: ToolInstance) {
  await ElMessageBox.confirm(`停用工具实例 ${row.code}？`, '确认')
  try {
    await disableToolInstance(row.id)
    ElMessage.success('已停用')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

watch(isSonar, (v) => {
  if (v && dlg.value) {
    applySonarFieldsFromAuth(parseAuthSafe())
    loadCapabilities()
    loadScannerPkg()
  }
})

onMounted(load)
</script>

<style scoped>
.scanner-box {
  width: 100%;
}
.scanner-info {
  font-size: 13px;
  line-height: 1.6;
  margin-bottom: 8px;
  color: var(--el-text-color-regular);
}
.scanner-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.hint {
  margin-top: 6px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.4;
}
</style>
