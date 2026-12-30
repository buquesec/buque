<template>
  <div class="page">
    <div class="page-topbar">
      <h1>任务门禁</h1>
      <el-button v-if="canEdit" type="primary" @click="openCreate">新建策略</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head">
            <span class="card-title">
              策略列表
              <el-popover placement="bottom-start" :width="460" trigger="hover">
                <template #reference>
                  <button type="button" class="help-btn" aria-label="任务门禁说明">
                    <el-icon :size="16"><QuestionFilled /></el-icon>
                  </button>
                </template>
                <div class="help-pop">
                  入库后按已启用策略评估。未命中视为通过。
                </div>
              </el-popover>
            </span>
          </div>
        </template>
        <el-table :data="rows" stripe border size="small">
          <el-table-column prop="name" label="名称" min-width="140" show-overflow-tooltip />
          <el-table-column label="启用" width="70">
            <template #default="{ row }">{{ row.enabled ? '是' : '否' }}</template>
          </el-table-column>
          <el-table-column label="范围" min-width="160" show-overflow-tooltip>
            <template #default="{ row }">{{ scopeLabel(row) }}</template>
          </el-table-column>
          <el-table-column label="仓库/分支" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ repoLabel(row) }}</template>
          </el-table-column>
          <el-table-column label="数据源" width="100">
            <template #default="{ row }">{{ countScopeLabel(row.countScope) }}</template>
          </el-table-column>
          <el-table-column label="漏洞策略" min-width="220" show-overflow-tooltip>
            <template #default="{ row }">{{ rulesLabel(row) }}</template>
          </el-table-column>
          <el-table-column label="基线/白名单" width="120">
            <template #default="{ row }">
              {{ (row.honorBaseline ? '基线' : '') + (row.honorBaseline && row.honorWhitelist ? '、' : '') + (row.honorWhitelist ? '白名单' : '') || '不关联' }}
            </template>
          </el-table-column>
          <el-table-column label="生效时间" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">{{ timeLabel(row) }}</template>
          </el-table-column>
          <el-table-column label="触发次数" width="100" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="openLogs(row)">{{ row.triggerCount ?? 0 }}</el-button>
            </template>
          </el-table-column>
          <el-table-column label="操作" :width="36 + (1 + (canEdit ? 2 : 0)) * 28" fixed="right">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="日志" :icon="Memo" @click="openLogs(row)" />
                <RowOp v-if="canEdit" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
                <RowOp v-if="canEdit" tip="删除" :icon="Delete" type="danger" @click="removeRow(row)" />
              </div>
            </template>
          </el-table-column>
        </el-table>
        <p v-if="!rows.length" class="hint">暂无策略</p>
      </el-card>
    </div>

    <el-dialog v-model="dlg" :title="editingId ? '编辑门禁策略' : '新建门禁策略'" width="800px" destroy-on-close>
      <el-form label-width="120px">
        <el-form-item label="名称" required>
          <el-input v-model="form.name" placeholder="策略名称" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" />
        </el-form-item>
        <el-form-item label="生效范围" required>
          <el-select v-model="form.scopeType" style="width: 100%" @change="onScopeTypeChange">
            <el-option label="全平台" value="ALL" />
            <el-option label="项目" value="PROJECT" />
            <el-option label="应用系统" value="APP_SYSTEM" />
            <el-option label="系统模块" value="APP_SUBSYSTEM" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.scopeType === 'PROJECT'" label="项目" required>
          <el-select v-model="form.scopeId" filterable placeholder="请选择项目" style="width: 100%">
            <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.scopeType === 'APP_SYSTEM'" label="应用系统" required>
          <el-select v-model="form.scopeId" filterable placeholder="请选择应用系统" style="width: 100%">
            <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <template v-if="form.scopeType === 'APP_SUBSYSTEM'">
          <el-form-item label="应用系统">
            <el-select
              v-model="form.parentSystemId"
              filterable
              clearable
              placeholder="先选系统（可筛选模块）"
              style="width: 100%"
              @change="form.scopeId = undefined"
            >
              <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
          <el-form-item label="系统模块" required>
            <el-select v-model="form.scopeId" filterable placeholder="请选择系统模块" style="width: 100%">
              <el-option v-for="s in filteredSubsystems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
        </template>
        <el-form-item label="仓库地址">
          <el-input v-model="form.repoUrl" placeholder="可选，空则不限制" />
        </el-form-item>
        <el-form-item label="分支">
          <el-input v-model="form.repoBranch" placeholder="可选，空则不限制" />
        </el-form-item>
        <el-form-item label="生效时间">
          <el-date-picker
            v-model="form.effectiveRange"
            type="datetimerange"
            range-separator="至"
            start-placeholder="开始"
            end-placeholder="结束"
            value-format="YYYY-MM-DDTHH:mm:ss"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item label="数据源" required>
          <el-select v-model="form.countScope" style="width: 100%">
            <el-option label="本次入库" value="THIS_JOB" />
            <el-option label="未处置" value="PENDING" />
            <el-option label="未关闭" value="OPEN" />
          </el-select>
        </el-form-item>
        <el-form-item label="关联基线">
          <el-switch v-model="form.honorBaseline" />
        </el-form-item>
        <el-form-item label="关联白名单">
          <el-switch v-model="form.honorWhitelist" />
        </el-form-item>
        <el-form-item label="条件关系" required>
          <el-radio-group v-model="form.failCombine">
            <el-radio value="OR">或（任一命中即不通过）</el-radio>
            <el-radio value="AND">与（全部命中才不通过）</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="漏洞策略" required>
          <div class="fail-rules">
            <div v-for="(rule, idx) in form.failRules" :key="idx" class="fail-rule-block">
              <div v-if="idx > 0" class="combine-chip">{{ form.failCombine === 'AND' ? '且' : '或' }}</div>
              <div class="fail-rule-row">
                <el-select v-model="rule.type" style="width: 168px" @change="onRuleTypeChange(rule)">
                  <el-option-group label="计数">
                    <el-option label="严重级别" value="SEVERITY_COUNT" />
                    <el-option label="监管漏洞" value="REGULATORY_COUNT" />
                  </el-option-group>
                  <el-option-group label="监管字段">
                    <el-option label="监管编号包含" value="REGULATORY_NO_CONTAINS" />
                    <el-option label="监管来源包含" value="REGULATORY_SOURCE_CONTAINS" />
                  </el-option-group>
                  <el-option-group label="漏洞字段">
                    <el-option label="名称包含" value="TITLE_CONTAINS" />
                    <el-option label="编号包含" value="VENDOR_CONTAINS" />
                    <el-option label="CVE包含" value="CVE_CONTAINS" />
                    <el-option label="CNVD包含" value="CNVD_CONTAINS" />
                    <el-option label="CNNVD包含" value="CNNVD_CONTAINS" />
                    <el-option label="CWE包含" value="CWE_CONTAINS" />
                    <el-option label="GHSA包含" value="GHSA_CONTAINS" />
                    <el-option label="类型包含" value="TYPE_CONTAINS" />
                    <el-option label="组件包含" value="COMPONENT_CONTAINS" />
                    <el-option label="位置包含" value="LOCATION_CONTAINS" />
                    <el-option label="描述包含" value="DESC_CONTAINS" />
                    <el-option label="指纹包含" value="FINGERPRINT_CONTAINS" />
                  </el-option-group>
                </el-select>
                <el-checkbox-group v-if="rule.type === 'SEVERITY_COUNT'" v-model="rule.severities">
                  <el-checkbox value="CRITICAL">严重</el-checkbox>
                  <el-checkbox value="HIGH">高危</el-checkbox>
                  <el-checkbox value="MEDIUM">中危</el-checkbox>
                  <el-checkbox value="LOW">低危</el-checkbox>
                </el-checkbox-group>
                <span v-else-if="rule.type === 'REGULATORY_COUNT'" class="fail-hint">已命中监管台账</span>
                <el-input
                  v-else
                  v-model="rule.value"
                  :placeholder="containsPlaceholder(rule.type)"
                  style="width: 200px"
                />
                <span class="fail-gt">大于</span>
                <el-input-number v-model="rule.gt" :min="0" :step="1" controls-position="right" style="width: 110px" />
                <el-button link type="danger" :disabled="form.failRules.length <= 1" @click="form.failRules.splice(idx, 1)">删除</el-button>
              </div>
            </div>
            <el-button size="small" @click="addRule">添加条件</el-button>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submit">保存</el-button>
      </template>
    </el-dialog>

    <el-drawer
      v-model="logDlg"
      :title="logTitle"
      direction="rtl"
      size="80%"
      destroy-on-close
      class="log-drawer"
    >
      <div class="log-drawer-body">
        <el-form class="log-query" inline @submit.prevent="searchLogs">
          <el-form-item label="关键词">
            <el-input
              v-model="logQuery.keyword"
              clearable
              placeholder="任务名称 / ID / 规则"
              style="width: 240px"
              @keyup.enter="searchLogs"
            />
          </el-form-item>
          <el-form-item label="触发时间">
            <el-date-picker
              v-model="logQuery.range"
              type="datetimerange"
              range-separator="至"
              start-placeholder="开始"
              end-placeholder="结束"
              value-format="YYYY-MM-DDTHH:mm:ss"
              style="width: 360px"
            />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="searchLogs">查询</el-button>
            <el-button @click="resetLogs">重置</el-button>
          </el-form-item>
        </el-form>
        <el-table
          :data="logRows"
          v-loading="logLoading"
          stripe
          border
          size="small"
          height="100%"
          class="log-table"
        >
          <el-table-column label="触发时间" width="180">
            <template #default="{ row }">{{ formatDateTime(row.triggeredAt) }}</template>
          </el-table-column>
          <el-table-column label="任务" min-width="220" show-overflow-tooltip>
            <template #default="{ row }">
              {{ row.scanTaskId ? `#${row.scanTaskId} · ${row.taskName || '未命名'}` : row.taskName || '—' }}
            </template>
          </el-table-column>
          <el-table-column label="结果" width="90">
            <template #default>
              <el-tag type="danger" size="small" effect="plain">不通过</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="命中条数" width="90" align="center">
            <template #default="{ row }">{{ row.hitCount ?? 0 }}</template>
          </el-table-column>
          <el-table-column label="数据源" width="90">
            <template #default="{ row }">{{ countScopeLabel(row.countScope) }}</template>
          </el-table-column>
          <el-table-column label="触发规则" min-width="280" show-overflow-tooltip>
            <template #default="{ row }">{{ row.reason || '—' }}</template>
          </el-table-column>
        </el-table>
        <div class="pager-bar">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next, jumper"
            :total="logTotal"
            v-model:page-size="logSize"
            :current-page="logPage + 1"
            :page-sizes="[10, 20, 50, 100]"
            @current-change="(p: number) => { logPage = p - 1; loadLogs() }"
            @size-change="() => { logPage = 0; loadLogs() }"
          />
        </div>
      </div>
    </el-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, EditPen, Memo, QuestionFilled } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  listTaskGatePolicies,
  createTaskGatePolicy,
  updateTaskGatePolicy,
  deleteTaskGatePolicy,
  listTaskGateTriggers,
  type GateFailRule,
  type TaskGatePolicy,
  type TaskGateTriggerLog,
} from '@/api/system'
import { listAppSubsystems, listAppSystems, listProjects, type AppSubsystem, type AppSystem, type ProjectAsset } from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'

type FailRuleForm = {
  type: string
  severities: string[]
  value: string
  gt: number
}

const { can } = usePermission()
const canEdit = computed(() => can('discovery.gate.manage') || can('system.vuln-config.gatePolicy'))

const loading = ref(false)
const saving = ref(false)
const rows = ref<TaskGatePolicy[]>([])
const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const dlg = ref(false)
const editingId = ref<number | null>(null)
const logDlg = ref(false)
const logLoading = ref(false)
const logRows = ref<TaskGateTriggerLog[]>([])
const logTotal = ref(0)
const logPage = ref(0)
const logSize = ref(20)
const logPolicy = ref<TaskGatePolicy | null>(null)
const logQuery = reactive({
  keyword: '',
  range: null as [string, string] | null,
})
const logTitle = computed(() =>
  logPolicy.value ? `触发日志 · ${logPolicy.value.name}` : '触发日志',
)
const form = reactive({
  name: '',
  enabled: true,
  scopeType: 'ALL' as 'ALL' | 'PROJECT' | 'APP_SYSTEM' | 'APP_SUBSYSTEM',
  scopeId: undefined as number | undefined,
  parentSystemId: undefined as number | undefined,
  repoUrl: '',
  repoBranch: '',
  effectiveRange: null as [string, string] | null,
  countScope: 'THIS_JOB',
  honorBaseline: true,
  honorWhitelist: true,
  failCombine: 'OR' as 'OR' | 'AND',
  failRules: [blankSeverityRule()] as FailRuleForm[],
})

const filteredSubsystems = computed(() => {
  if (!form.parentSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === form.parentSystemId)
})

function blankSeverityRule(): FailRuleForm {
  return { type: 'SEVERITY_COUNT', severities: ['CRITICAL'], value: '', gt: 0 }
}

function isCountRule(type: string) {
  return type === 'SEVERITY_COUNT' || type === 'REGULATORY_COUNT'
}

function addRule() {
  form.failRules.push({ type: 'TITLE_CONTAINS', severities: [], value: '', gt: 0 })
}

function onRuleTypeChange(rule: FailRuleForm) {
  if (rule.type === 'SEVERITY_COUNT') {
    if (!rule.severities.length) rule.severities = ['CRITICAL']
    rule.value = ''
  } else if (rule.type === 'REGULATORY_COUNT') {
    rule.severities = []
    rule.value = ''
  } else {
    rule.severities = []
  }
}

function containsPlaceholder(type: string) {
  const map: Record<string, string> = {
    VENDOR_CONTAINS: '第三方编号包含…',
    CVE_CONTAINS: 'CVE 包含…',
    CNVD_CONTAINS: 'CNVD 包含…',
    CNNVD_CONTAINS: 'CNNVD 包含…',
    CWE_CONTAINS: 'CWE 包含…',
    GHSA_CONTAINS: 'GHSA 包含…',
    TYPE_CONTAINS: '漏洞类型包含…',
    COMPONENT_CONTAINS: '组件名称包含…',
    LOCATION_CONTAINS: '位置包含…',
    DESC_CONTAINS: '描述包含…',
    FINGERPRINT_CONTAINS: '指纹包含…',
    REGULATORY_NO_CONTAINS: '监管编号 / 厂商编号…',
    REGULATORY_SOURCE_CONTAINS: '监管来源包含…',
  }
  return map[type] || '漏洞名称包含…'
}

function countScopeLabel(code?: string) {
  if (code === 'OPEN') return '未关闭'
  if (code === 'THIS_JOB') return '本次入库'
  return '未处置'
}

function scopeLabel(row: TaskGatePolicy) {
  if (!row.scopeType) return row.scopeName || '全平台'
  const t = row.scopeType === 'PROJECT' ? '项目' : row.scopeType === 'APP_SYSTEM' ? '应用系统' : '系统模块'
  return `${t} · ${row.scopeName || '#' + row.scopeId}`
}

function repoLabel(row: TaskGatePolicy) {
  if (!row.repoUrl && !row.repoBranch) return '不限制'
  return [row.repoUrl, row.repoBranch].filter(Boolean).join(' @ ')
}

function timeLabel(row: TaskGatePolicy) {
  if (!row.effectiveFrom && !row.effectiveTo) return '不限制'
  return `${row.effectiveFrom ? formatDateTime(row.effectiveFrom) : '…'} ~ ${row.effectiveTo ? formatDateTime(row.effectiveTo) : '…'}`
}

function ruleText(r: GateFailRule) {
  const gt = r.gt ?? 0
  const type = r.type || (r.severities?.length ? 'SEVERITY_COUNT' : 'TITLE_CONTAINS')
  if (type === 'SEVERITY_COUNT') {
    const map: Record<string, string> = { CRITICAL: '严重', HIGH: '高危', MEDIUM: '中危', LOW: '低危' }
    const labels = (r.severities || []).map((s) => map[s] || s).join('/')
    return `${labels || '级别'} > ${gt}`
  }
  if (type === 'REGULATORY_COUNT') {
    return `监管漏洞 > ${gt}`
  }
  const names: Record<string, string> = {
    TITLE_CONTAINS: '名称包含',
    VENDOR_CONTAINS: '编号包含',
    CVE_CONTAINS: 'CVE包含',
    CNVD_CONTAINS: 'CNVD包含',
    CNNVD_CONTAINS: 'CNNVD包含',
    CWE_CONTAINS: 'CWE包含',
    GHSA_CONTAINS: 'GHSA包含',
    TYPE_CONTAINS: '类型包含',
    COMPONENT_CONTAINS: '组件包含',
    LOCATION_CONTAINS: '位置包含',
    DESC_CONTAINS: '描述包含',
    FINGERPRINT_CONTAINS: '指纹包含',
    REGULATORY_NO_CONTAINS: '监管编号包含',
    REGULATORY_SOURCE_CONTAINS: '监管来源包含',
  }
  return `${names[type] || type}「${r.value || ''}」> ${gt}`
}

function rulesLabel(row: TaskGatePolicy) {
  const parts = (row.failRules || []).map(ruleText)
  if (!parts.length) return '—'
  return parts.join(row.failCombine === 'AND' ? ' 且 ' : ' 或 ')
}

function resetForm() {
  form.name = ''
  form.enabled = true
  form.scopeType = 'ALL'
  form.scopeId = undefined
  form.parentSystemId = undefined
  form.repoUrl = ''
  form.repoBranch = ''
  form.effectiveRange = null
  form.countScope = 'THIS_JOB'
  form.honorBaseline = true
  form.honorWhitelist = true
  form.failCombine = 'OR'
  form.failRules = [blankSeverityRule()]
}

function onScopeTypeChange() {
  form.scopeId = undefined
  form.parentSystemId = undefined
}

function toIso(local: string | undefined) {
  if (!local) return null
  return local.includes('+') || local.endsWith('Z') ? local : `${local}+08:00`
}

function toFormRule(r: GateFailRule): FailRuleForm {
  const type = r.type || (r.severities?.length ? 'SEVERITY_COUNT' : 'TITLE_CONTAINS')
  return {
    type,
    severities: [...(r.severities || [])],
    value: r.value || '',
    gt: r.gt ?? 0,
  }
}

function openCreate() {
  editingId.value = null
  resetForm()
  dlg.value = true
}

function openEdit(row: TaskGatePolicy) {
  editingId.value = row.id
  form.name = row.name
  form.enabled = !!row.enabled
  form.scopeType = (row.scopeType as typeof form.scopeType) || 'ALL'
  form.scopeId = row.scopeId ?? undefined
  form.repoUrl = row.repoUrl || ''
  form.repoBranch = row.repoBranch || ''
  form.countScope = row.countScope || 'THIS_JOB'
  form.honorBaseline = row.honorBaseline !== false
  form.honorWhitelist = row.honorWhitelist !== false
  form.failCombine = row.failCombine === 'AND' ? 'AND' : 'OR'
  form.failRules = row.failRules?.length ? row.failRules.map(toFormRule) : [blankSeverityRule()]
  const from = row.effectiveFrom ? row.effectiveFrom.slice(0, 19) : ''
  const to = row.effectiveTo ? row.effectiveTo.slice(0, 19) : ''
  form.effectiveRange = from && to ? [from, to] : null
  if (form.scopeType === 'APP_SUBSYSTEM' && form.scopeId) {
    form.parentSystemId = subsystems.value.find((s) => s.id === form.scopeId)?.appSystemId
  } else {
    form.parentSystemId = undefined
  }
  dlg.value = true
}

function validRules() {
  return form.failRules.filter((r) => {
    if (r.type === 'SEVERITY_COUNT') return r.severities.length > 0
    if (r.type === 'REGULATORY_COUNT') return true
    return !!r.value.trim()
  })
}

async function submit() {
  if (!form.name.trim()) {
    ElMessage.warning('请填写策略名称')
    return
  }
  if (form.scopeType !== 'ALL' && !form.scopeId) {
    ElMessage.warning('请选择生效范围')
    return
  }
  const failRules = validRules()
  if (!failRules.length) {
    ElMessage.warning('请至少配置一条有效的漏洞策略条件')
    return
  }
  const body = {
    name: form.name.trim(),
    enabled: form.enabled,
    scopeType: form.scopeType === 'ALL' ? null : form.scopeType,
    scopeId: form.scopeType === 'ALL' ? null : form.scopeId,
    repoUrl: form.repoUrl.trim() || null,
    repoBranch: form.repoBranch.trim() || null,
    effectiveFrom: toIso(form.effectiveRange?.[0]),
    effectiveTo: toIso(form.effectiveRange?.[1]),
    countScope: form.countScope,
    honorBaseline: form.honorBaseline,
    honorWhitelist: form.honorWhitelist,
    failCombine: form.failCombine,
    failRules: failRules.map((r) => ({
      type: r.type,
      severities: r.type === 'SEVERITY_COUNT' ? r.severities : undefined,
      value: isCountRule(r.type) ? undefined : r.value.trim(),
      gt: r.gt,
    })),
  }
  saving.value = true
  try {
    if (editingId.value) {
      await updateTaskGatePolicy(editingId.value, body)
    } else {
      await createTaskGatePolicy(body)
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

async function openLogs(row: TaskGatePolicy) {
  logPolicy.value = row
  logPage.value = 0
  logQuery.keyword = ''
  logQuery.range = null
  logDlg.value = true
  await loadLogs()
}

function searchLogs() {
  logPage.value = 0
  loadLogs()
}

function resetLogs() {
  logQuery.keyword = ''
  logQuery.range = null
  logPage.value = 0
  loadLogs()
}

async function loadLogs() {
  if (!logPolicy.value) return
  logLoading.value = true
  try {
    const { data } = await listTaskGateTriggers(logPolicy.value.id, {
      page: logPage.value,
      size: logSize.value,
      keyword: logQuery.keyword.trim() || undefined,
      from: toIso(logQuery.range?.[0]) || undefined,
      to: toIso(logQuery.range?.[1]) || undefined,
    })
    logRows.value = data.content || []
    logTotal.value = data.totalElements || 0
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    logLoading.value = false
  }
}

async function removeRow(row: TaskGatePolicy) {
  try {
    await ElMessageBox.confirm(`删除策略「${row.name}」？不影响已评过的任务结论。`, '删除确认', { type: 'warning' })
  } catch {
    return
  }
  try {
    await deleteTaskGatePolicy(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function load() {
  loading.value = true
  try {
    const [pol, proj, sys, sub] = await Promise.all([
      listTaskGatePolicies(),
      listProjects(),
      listAppSystems(),
      listAppSubsystems(),
    ])
    rows.value = pol.data || []
    projects.value = proj.data || []
    systems.value = sys.data || []
    subsystems.value = sub.data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.page-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.card-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.help-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0;
  border: none;
  background: transparent;
  color: var(--el-text-color-secondary);
  cursor: help;
  line-height: 1;
}
.help-btn:hover {
  color: var(--el-color-primary);
}
.help-pop {
  font-size: 13px;
  line-height: 1.55;
  color: var(--el-text-color-regular);
}
.fail-rules {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}
.fail-rule-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.combine-chip {
  font-size: 12px;
  color: var(--el-color-primary);
  padding-left: 4px;
}
.fail-rule-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.fail-gt {
  color: var(--el-text-color-regular);
  font-size: 13px;
}
.fail-hint {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.hint {
  margin: 12px 0 0;
  color: #6b7280;
  font-size: 13px;
  line-height: 1.5;
}
.pager-bar {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
  flex-shrink: 0;
}
.log-drawer-body {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
}
.log-query {
  margin-bottom: 4px;
  flex-shrink: 0;
}
.log-query :deep(.el-form-item) {
  margin-bottom: 12px;
}
.log-table {
  flex: 1;
  min-height: 0;
}
:deep(.log-drawer .el-drawer__body) {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  padding-top: 8px;
}
</style>
