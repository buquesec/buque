<template>
  <div class="page">
    <div class="page-topbar">
      <h1>{{ draftId ? '继续填写检测任务' : '发起检测任务' }}</h1>
      <div class="toolbar-actions">
        <el-button @click="router.push('/discovery/tasks')">返回任务列表</el-button>
      </div>
    </div>
    <div class="page-body">
    <el-card shadow="never">
      <el-form label-width="120px" class="sync-form">
        <el-row :gutter="32">
          <el-col :xs="24" :lg="12">
            <el-form-item label="任务名称">
              <el-input v-model="form.taskName" placeholder="可选" />
            </el-form-item>
            <el-form-item label="项目">
              <el-select
                v-model="form.defaultProjectAssetId"
                clearable
                filterable
                placeholder="可选"
                style="width: 100%"
                @change="onProjectChange"
              >
                <el-option v-for="p in scopedProjects" :key="p.id" :label="`${p.name} (${p.code})`" :value="p.id" />
              </el-select>
            </el-form-item>
            <el-form-item label="应用系统">
              <el-select
                v-model="form.defaultAppSystemId"
                clearable
                filterable
                placeholder="可选"
                style="width: 100%"
                @change="onSystemChange"
              >
                <el-option v-for="s in filteredSystems" :key="s.id" :label="`${s.name} (${s.code})`" :value="s.id" />
              </el-select>
            </el-form-item>
            <el-form-item label="系统模块">
              <el-select
                v-model="form.defaultAppSubsystemId"
                clearable
                filterable
                placeholder="可选"
                style="width: 100%"
                @change="onSubsystemChange"
              >
                <el-option
                  v-for="s in filteredSubsystems"
                  :key="s.id"
                  :label="`${s.name} (${s.code})`"
                  :value="s.id"
                />
              </el-select>
            </el-form-item>
            <el-form-item label="系统模块版本">
              <el-select
                v-model="form.defaultAppSubsystemVersionId"
                clearable
                filterable
                placeholder="请先选择系统模块；不选则用最新版本"
                style="width: 100%"
                :disabled="!form.defaultAppSubsystemId"
                :loading="versionLoading"
              >
                <el-option
                  v-for="v in subsystemVersions"
                  :key="v.id"
                  :label="v.latest ? `${v.version}（最新）` : v.version"
                  :value="v.id"
                />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :lg="12">
            <div class="tool-section-title">工具与任务配置</div>
            <el-form-item label="工具实例">
              <el-select v-model="form.toolInstanceCode" filterable style="width: 100%">
                <el-option
                  v-for="t in tools"
                  :key="t.code"
                  :label="`${t.name} (${t.code}) · ${t.integrationMethod || 'API_PULL'}`"
                  :value="t.code"
                />
              </el-select>
            </el-form-item>
            <template v-if="isSonarTool">
              <el-form-item v-if="form.defaultAppSystemId || form.defaultAppSubsystemId" label="关联仓库">
                <el-select
                  v-model="selectedRepoKey"
                  clearable
                  filterable
                  :loading="repoLoading"
                  :placeholder="linkedRepos.length ? '选择要使用的仓库' : '该应用和模块还没有维护仓库'"
                  style="width: 100%"
                  @change="applyLinkedRepo"
                >
                  <el-option v-for="repo in linkedRepos" :key="repo.key" :label="repo.label" :value="repo.key" />
                </el-select>
                <div class="repo-hint">
                  {{ linkedRepos.length
                    ? '已带出该应用或模块维护的仓库。多个时可切换。地址和分支可改，只作用于本次任务。'
                    : '还没有关联仓库，请直接填写下面的地址和分支。' }}
                </div>
              </el-form-item>
              <el-form-item label="仓库类型">
                <el-radio-group v-model="taskConfig.repoType">
                  <el-radio-button value="GIT">Git</el-radio-button>
                  <el-radio-button value="SVN">SVN</el-radio-button>
                </el-radio-group>
              </el-form-item>
              <el-form-item label="仓库地址">
                <el-input
                  v-model="taskConfig.repoUrl"
                  clearable
                  :placeholder="taskConfig.repoType === 'SVN'
                    ? 'svn://host/repo 或 http(s)://host/svn/repo'
                    : 'https://host/org/repo.git 或本地路径'"
                />
              </el-form-item>
              <el-form-item label="分支">
                <el-input
                  v-model="taskConfig.branch"
                  clearable
                  :placeholder="taskConfig.repoType === 'SVN' ? '可选，如 trunk' : '可选，如 main'"
                />
              </el-form-item>
              <el-form-item label="仓库账号">
                <el-input v-model="taskConfig.username" clearable placeholder="默认用工具实例" />
              </el-form-item>
              <el-form-item label="仓库密码">
                <el-input
                  v-model="taskConfig.password"
                  type="password"
                  show-password
                  clearable
                  placeholder="默认用工具实例"
                />
              </el-form-item>
              <el-form-item
                v-if="canAny('discovery.tasks.sync', 'discovery.sync.run', 'discovery.tools.test')"
                label=" "
              >
                <el-button :loading="testingRepo" @click="runRepoTest">连通性测试</el-button>
              </el-form-item>
            </template>
            <template v-else-if="isDependencyTrack">
              <el-form-item label="上传 SBOM">
                <el-upload
                  :auto-upload="false"
                  :limit="1"
                  accept=".json,.xml,.spdx"
                  :on-change="onSbomChange"
                  :on-remove="onSbomRemove"
                >
                  <el-button>选择文件</el-button>
                  <template #tip>
                    <div class="repo-hint">
                      CycloneDX 的 JSON、XML，带具体版本号的 pom.xml，或 SPDX JSON。pom 和 SPDX 会先转成 CycloneDX 再交给 Dependency-Track。执行必须上传。已有结果请到任务列表点重新拉取。
                    </div>
                  </template>
                </el-upload>
              </el-form-item>
            </template>
            <el-form-item v-else label="分析分支">
              <el-input
                v-model="taskConfig.branch"
                clearable
                placeholder="可选，对应 Sonar 分析分支，如 main"
              />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item class="sync-actions" label-width="0">
          <el-button
            v-if="canAny('discovery.tasks.sync', 'discovery.tasks.edit')"
            :loading="draftSaving"
            @click="saveDraftAndExit"
          >
            暂存退出
          </el-button>
          <el-button
            v-if="canAny('discovery.tasks.sync', 'discovery.sync.run') && (isSonarTool || isDependencyTrack)"
            type="primary"
            :loading="scanLoading"
            @click="runScan"
          >
            执行
          </el-button>
        </el-form-item>
      </el-form>

      <el-alert
        v-if="result"
        :type="result.asyncAccepted ? 'info' : 'success'"
        :closable="false"
        :title="result.asyncAccepted ? '扫描任务已提交' : '同步完成'"
        :description="resultDesc"
      />
    </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, type UploadFile } from 'element-plus'
import {
  getScanTask,
  listToolInstances,
  rerunScanTask,
  saveDraftScanTask,
  syncPull,
  uploadDependencyTrackBom,
  testRepoConnectivity,
  type SyncPullResponse,
  type ToolInstance,
} from '@/api/discovery'
import {
  listAppSubsystems,
  listAppSubsystemRepos,
  listAppSubsystemVersions,
  listAppSystemRepos,
  listAppSystems,
  listProjects,
  type AppSubsystem,
  type AppSystem,
  type AssetRepo,
  type AssetVersion,
  type ProjectAsset,
} from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'
import { projectInScope, subsystemInScope, systemInScope } from '@/utils/dataScope'
import { useRoute, useRouter } from 'vue-router'

const { canAny } = usePermission()
const router = useRouter()
const route = useRoute()
const user = useUserStore()
const dataScope = computed(() => user.me?.dataScope)
const tools = ref<ToolInstance[]>([])
const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const subsystemVersions = ref<AssetVersion[]>([])
const versionLoading = ref(false)
const linkedRepos = ref<LinkedRepo[]>([])
const selectedRepoKey = ref('')
const repoLoading = ref(false)
const scanLoading = ref(false)
const draftSaving = ref(false)
const draftId = ref<number | null>(null)
const skipCredsWatch = ref(false)
const testingRepo = ref(false)
const result = ref<SyncPullResponse | null>(null)
const form = reactive({
  toolInstanceCode: '',
  taskName: '',
  defaultProjectAssetId: undefined as number | undefined,
  defaultAppSystemId: undefined as number | undefined,
  defaultAppSubsystemId: undefined as number | undefined,
  defaultAppSubsystemVersionId: undefined as number | undefined,
})
const taskConfig = reactive({
  repoType: 'GIT',
  repoUrl: '',
  branch: '',
  username: '',
  password: '',
})

const selectedTool = computed(() => tools.value.find((t) => t.code === form.toolInstanceCode))
const isSonarTool = computed(() => {
  const code = (selectedTool.value?.adapterCode || 'sonarqube').toLowerCase()
  return !form.toolInstanceCode || code === 'sonarqube'
})
const isDependencyTrack = computed(() => selectedTool.value?.adapterCode === 'dependency-track')
const sbomFile = ref<File | null>(null)

function onSbomChange(file: UploadFile) {
  sbomFile.value = file.raw ?? null
}

function onSbomRemove() {
  sbomFile.value = null
}

watch(
  () => form.toolInstanceCode,
  () => {
    if (skipCredsWatch.value) return
    applyCredsFromInstance()
  },
)

const filteredSystems = computed(() => {
  let list = systems.value.filter((s) => systemInScope(dataScope.value, s))
  if (!form.defaultProjectAssetId) return list
  const project = projects.value.find((p) => p.id === form.defaultProjectAssetId)
  const ids = project?.appSystemIds
  if (!ids?.length) return list
  const set = new Set(ids)
  return list.filter((s) => set.has(s.id))
})

const filteredSubsystems = computed(() => {
  const byId = new Map(systems.value.map((s) => [s.id, s]))
  let list = subsystems.value.filter((s) =>
    subsystemInScope(dataScope.value, s, byId.get(s.appSystemId)),
  )
  if (!form.defaultAppSystemId) return list
  return list.filter((s) => s.appSystemId === form.defaultAppSystemId)
})

const scopedProjects = computed(() =>
  projects.value.filter((p) => projectInScope(dataScope.value, p, systems.value)),
)

const resultDesc = computed(() => {
  const r = result.value
  if (!r) return ''
  if (r.asyncAccepted) {
    return r.message || '已提交'
  }
  return `scanTask=${r.scanTaskId}, inserted=${r.inserted}, updated=${r.updated}, skipped=${r.skipped}, rejected=${r.rejected}${r.gateResult === 'FAIL' ? '，门禁不通过' : r.gateResult === 'PASS' ? '，门禁通过' : ''}`
})

interface LinkedRepo {
  key: string
  label: string
  repoType: string
  repoUrl: string
  branch: string
  username: string
}

function clearLinkedRepos(clearFields: boolean) {
  linkedRepos.value = []
  selectedRepoKey.value = ''
  if (!clearFields) return
  taskConfig.repoUrl = ''
  taskConfig.branch = ''
  taskConfig.repoType = 'GIT'
}

function toLinkedRepo(repo: AssetRepo, source: string): LinkedRepo {
  const branch = repo.branch?.trim() || ''
  const type = (repo.repoType || 'GIT').toUpperCase() === 'SVN' ? 'SVN' : 'GIT'
  const where = branch ? `${repo.repoUrl} @ ${branch}` : repo.repoUrl
  return {
    key: `${source}-${repo.id}`,
    label: `${source} · ${type} · ${where}`,
    repoType: type,
    repoUrl: repo.repoUrl,
    branch,
    username: repo.username?.trim() || '',
  }
}

function applyLinkedRepo() {
  const repo = linkedRepos.value.find((item) => item.key === selectedRepoKey.value)
  if (!repo) return
  applyCredsFromInstance()
  taskConfig.repoType = repo.repoType
  taskConfig.repoUrl = repo.repoUrl
  taskConfig.branch = repo.branch
  if (repo.username) taskConfig.username = repo.username
}

async function loadLinkedRepos(keepCurrent: boolean) {
  const systemId = form.defaultAppSystemId
  const subsystemId = form.defaultAppSubsystemId
  if (!systemId && !subsystemId) {
    clearLinkedRepos(!keepCurrent)
    return
  }
  repoLoading.value = true
  try {
    const collected: LinkedRepo[] = []
    const seen = new Set<string>()
    const pushAll = (rows: AssetRepo[] | undefined, source: string) => {
      for (const row of rows || []) {
        const item = toLinkedRepo(row, source)
        const identity = `${item.repoType}|${item.repoUrl}|${item.branch}`
        if (seen.has(identity)) continue
        seen.add(identity)
        collected.push(item)
      }
    }
    if (subsystemId) {
      const { data } = await listAppSubsystemRepos(subsystemId)
      pushAll(data, '模块')
    }
    if (systemId) {
      const { data } = await listAppSystemRepos(systemId)
      pushAll(data, '系统')
    }
    linkedRepos.value = collected
    if (keepCurrent) {
      const current = collected.find(
        (item) => item.repoUrl === taskConfig.repoUrl.trim() && item.branch === taskConfig.branch.trim(),
      )
      selectedRepoKey.value = current?.key || ''
      return
    }
    if (!collected.length) {
      selectedRepoKey.value = ''
      taskConfig.repoUrl = ''
      taskConfig.branch = ''
      return
    }
    selectedRepoKey.value = collected[0].key
    applyLinkedRepo()
  } catch (e) {
    linkedRepos.value = []
    selectedRepoKey.value = ''
    ElMessage.error((e as Error).message)
  } finally {
    repoLoading.value = false
  }
}

function onProjectChange() {
  form.defaultAppSystemId = undefined
  form.defaultAppSubsystemId = undefined
  form.defaultAppSubsystemVersionId = undefined
  subsystemVersions.value = []
  clearLinkedRepos(true)
}

function onSystemChange() {
  form.defaultAppSubsystemId = undefined
  form.defaultAppSubsystemVersionId = undefined
  subsystemVersions.value = []
  void loadLinkedRepos(false)
}

async function onSubsystemChange() {
  form.defaultAppSubsystemVersionId = undefined
  subsystemVersions.value = []
  const sid = form.defaultAppSubsystemId
  if (!sid) {
    void loadLinkedRepos(false)
    return
  }
  versionLoading.value = true
  try {
    const { data } = await listAppSubsystemVersions(sid)
    subsystemVersions.value = data || []
    const latest = subsystemVersions.value.find((v) => v.latest)
    if (latest) {
      form.defaultAppSubsystemVersionId = latest.id
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    versionLoading.value = false
  }
  await loadLinkedRepos(false)
}

onMounted(async () => {
  try {
    const [t, p, s, sub] = await Promise.all([
      listToolInstances(),
      listProjects(),
      listAppSystems(),
      listAppSubsystems(),
    ])
    tools.value = (t.data || []).filter((x) => x.status !== 'DISABLED')
    projects.value = p.data || []
    systems.value = s.data || []
    subsystems.value = sub.data || []
    const qid = Number(route.query.draftId)
    if (Number.isFinite(qid) && qid > 0) {
      await loadDraft(qid)
    } else if (tools.value.length) {
      form.toolInstanceCode = tools.value[0].code
      applyCredsFromInstance()
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
})

function applyCredsFromInstance() {
  const auth = selectedTool.value?.authConfig || {}
  taskConfig.username = auth.repoUsername != null ? String(auth.repoUsername) : ''
  const pwd = auth.repoPassword
  taskConfig.password = pwd != null && String(pwd) !== '' ? String(pwd) : ''
  if (!taskConfig.branch.trim() && auth.branch != null && String(auth.branch).trim()) {
    taskConfig.branch = String(auth.branch)
  }
}

async function loadDraft(id: number) {
  skipCredsWatch.value = true
  try {
    const { data } = await getScanTask(id)
    if ((data.status || '').toUpperCase() !== 'DRAFT') {
      ElMessage.warning('该任务不是暂存状态，已打开编辑前的创建页')
      if (tools.value.length && !form.toolInstanceCode) {
        form.toolInstanceCode = tools.value[0].code
        applyCredsFromInstance()
      }
      return
    }
    draftId.value = data.id
    form.taskName = data.name === '未命名草稿' ? '' : (data.name || '')
    form.toolInstanceCode = data.toolInstanceId || (tools.value[0]?.code || '')
    form.defaultProjectAssetId = data.projectAssetId
    form.defaultAppSystemId = data.appSystemId
    form.defaultAppSubsystemId = data.appSubsystemId
    form.defaultAppSubsystemVersionId = data.appSubsystemVersionId
    taskConfig.repoType = (data.repoType || 'GIT').toUpperCase() === 'SVN' ? 'SVN' : 'GIT'
    taskConfig.repoUrl = data.repoUrl || ''
    taskConfig.branch = data.repoBranch || ''
    applyCredsFromInstance()
    if (data.repoUsername) {
      taskConfig.username = data.repoUsername
    }
    if (data.hasRepoPassword) {
      taskConfig.password = '******'
    }
    if (form.defaultAppSubsystemId) {
      await onSubsystemChangeKeepVersion(data.appSubsystemVersionId)
    }
    await loadLinkedRepos(true)
  } finally {
    skipCredsWatch.value = false
  }
}

async function onSubsystemChangeKeepVersion(preferredVersionId?: number) {
  subsystemVersions.value = []
  const sid = form.defaultAppSubsystemId
  if (!sid) return
  versionLoading.value = true
  try {
    const { data } = await listAppSubsystemVersions(sid)
    subsystemVersions.value = data || []
    if (preferredVersionId && subsystemVersions.value.some((v) => v.id === preferredVersionId)) {
      form.defaultAppSubsystemVersionId = preferredVersionId
    } else {
      const latest = subsystemVersions.value.find((v) => v.latest)
      form.defaultAppSubsystemVersionId = latest?.id
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    versionLoading.value = false
  }
}

function buildTaskConfig() {
  const cfg: Record<string, string> = {}
  if (taskConfig.branch.trim()) cfg.branch = taskConfig.branch.trim()
  if (isSonarTool.value) {
    cfg.repoType = taskConfig.repoType
    if (taskConfig.repoUrl.trim()) cfg.repoUrl = taskConfig.repoUrl.trim()
    if (taskConfig.username.trim()) cfg.username = taskConfig.username.trim()
    if (taskConfig.password && taskConfig.password !== '******') cfg.password = taskConfig.password
  }
  return Object.keys(cfg).length ? cfg : undefined
}

function buildPayload() {
  return {
    toolInstanceCode: form.toolInstanceCode,
    taskName: form.taskName || undefined,
    defaultProjectAssetId: form.defaultProjectAssetId,
    defaultAppSystemId: form.defaultAppSystemId,
    defaultAppSubsystemId: form.defaultAppSubsystemId,
    defaultAppSubsystemVersionId: form.defaultAppSubsystemVersionId,
    taskConfig: buildTaskConfig(),
  }
}

function buildDraftBody() {
  return {
    id: draftId.value || undefined,
    name: form.taskName.trim() || undefined,
    toolInstanceId: form.toolInstanceCode || null,
    projectAssetId: form.defaultProjectAssetId ?? null,
    appSystemId: form.defaultAppSystemId ?? null,
    appSubsystemId: form.defaultAppSubsystemId ?? null,
    appSubsystemVersionId: form.defaultAppSubsystemVersionId ?? null,
    repoType: isSonarTool.value ? taskConfig.repoType : null,
    repoUrl: taskConfig.repoUrl.trim() || null,
    repoBranch: taskConfig.branch.trim() || null,
    repoUsername: taskConfig.username.trim() || null,
    repoPassword: taskConfig.password,
  }
}

async function saveDraftAndExit() {
  draftSaving.value = true
  try {
    const { data } = await saveDraftScanTask(buildDraftBody())
    draftId.value = data.id
    ElMessage.success('已暂存')
    await router.push('/discovery/tasks')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    draftSaving.value = false
  }
}

async function runScan() {
  if (!form.toolInstanceCode) {
    ElMessage.warning('请选择工具实例')
    return
  }
  if (isDependencyTrack.value && !form.defaultAppSubsystemId) {
    ElMessage.warning('请选择系统模块')
    return
  }
  if (isDependencyTrack.value && !sbomFile.value) {
    ElMessage.warning('请上传 SBOM 文件')
    return
  }
  if (isDependencyTrack.value && sbomFile.value) {
    scanLoading.value = true
    result.value = null
    try {
      const { data } = await uploadDependencyTrackBom(sbomFile.value, {
        ...buildPayload(),
        scanTaskId: draftId.value || undefined,
      })
      ElMessage.success('SBOM 已上传，漏洞已同步')
      result.value = data
      await router.push('/discovery/tasks')
    } catch (e) {
      ElMessage.error((e as Error).message)
    } finally {
      scanLoading.value = false
    }
    return
  }
  if (isSonarTool.value && !taskConfig.repoUrl.trim()) {
    ElMessage.warning('请填写 Git 或 SVN 仓库地址')
    return
  }
  scanLoading.value = true
  result.value = null
  try {
    if (draftId.value) {
      await saveDraftScanTask(buildDraftBody())
      const { data } = await rerunScanTask(draftId.value, {
        name: form.taskName.trim() || undefined,
        repoType: taskConfig.repoType,
        repoUrl: taskConfig.repoUrl.trim(),
        repoBranch: taskConfig.branch.trim() || undefined,
        username: taskConfig.username.trim() || undefined,
        password: taskConfig.password && taskConfig.password !== '******' ? taskConfig.password : undefined,
      })
      ElMessage.success(data.asyncAccepted ? '扫描任务已提交' : '同步完成')
    } else {
      const { data } = await syncPull(buildPayload())
      ElMessage.success(data.asyncAccepted ? '扫描任务已提交' : '同步完成')
    }
    await router.push('/discovery/tasks')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    scanLoading.value = false
  }
}

async function runRepoTest() {
  if (!form.toolInstanceCode) {
    ElMessage.warning('请选择工具实例')
    return
  }
  if (!taskConfig.repoUrl.trim()) {
    ElMessage.warning('请填写 Git 或 SVN 仓库地址')
    return
  }
  testingRepo.value = true
  try {
    const { data } = await testRepoConnectivity(buildPayload())
    ElMessage.success(data.message || '仓库连通成功')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    testingRepo.value = false
  }
}
</script>

<style scoped>
.sync-form {
  width: 100%;
}
.tool-section-title {
  margin: 0 0 12px;
  font-size: 13px;
  font-weight: 600;
  color: var(--el-text-color-regular);
}
.sync-actions {
  margin-top: 8px;
}
.repo-hint {
  margin-top: 6px;
  font-size: 12px;
  line-height: 1.4;
  color: var(--el-text-color-secondary);
}
</style>
