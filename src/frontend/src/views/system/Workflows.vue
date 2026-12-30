<template>
  <div class="page">
    <div class="page-topbar">
      <h1>流程管理</h1>
      <el-button v-if="can('system.workflows.create')" type="primary" @click="openCreateFlow">新建流程</el-button>
    </div>

    <el-tabs v-model="activeTab" class="wf-tabs">
      <el-tab-pane label="流程列表" name="flows" />
      <el-tab-pane label="阶段与流转" name="design" :disabled="!currentId" />
      <el-tab-pane label="版本" name="versions" :disabled="!currentId" />
      <el-tab-pane label="绑定规则" name="rules" />
    </el-tabs>

    <p v-if="current" class="ctx-line">
      当前流程：<strong>{{ current.name }}</strong>
      · 已发布：{{ current.publishedVersionNo != null ? `v${current.publishedVersionNo}` : '—' }}
      · 草稿：{{ current.draftVersionNo != null ? `v${current.draftVersionNo}` : '—' }}
      · 允许流转附件：{{ current.allowTransitionAttachment ? '是' : '否' }}
    </p>

    <!-- 流程列表 -->
    <el-card v-show="activeTab === 'flows'" shadow="never" v-loading="loading">
      <el-table :data="flows" stripe>
        <el-table-column prop="name" label="名称" min-width="160" />
        <el-table-column label="已发布版本" width="110">
          <template #default="{ row }">{{ row.publishedVersionNo != null ? `v${row.publishedVersionNo}` : '—' }}</template>
        </el-table-column>
        <el-table-column prop="stageCount" label="阶段数" width="90" />
        <el-table-column label="默认" width="80">
          <template #default="{ row }">{{ row.isDefault ? '是' : '—' }}</template>
        </el-table-column>
        <el-table-column label="状态" width="90">
          <template #default="{ row }">{{ row.enabled ? '启用' : '停用' }}</template>
        </el-table-column>
        <el-table-column
          label="操作"
          :width="36 + (2 + (can('system.workflows.edit') ? 1 : 0) + (can('system.workflows.delete') ? 1 : 0)) * 28"
          fixed="right"
        >
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp tip="查看" :icon="View" @click="viewFlow(row)" />
              <RowOp tip="设计" :icon="SetUp" @click="designFlow(row)" />
              <RowOp v-if="can('system.workflows.edit')" tip="编辑" :icon="EditPen" @click="openEditFlow(row)" />
              <RowOp v-if="can('system.workflows.delete')" tip="删除" :icon="Delete" type="danger" @click="onDeleteFlow(row)" />
            </div>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 阶段与流转 -->
    <div v-show="activeTab === 'design'" v-loading="draftLoading">
      <el-card shadow="never" class="preview-card">
        <div class="preview-head">
          <div>
            <strong>{{ designTitle }}</strong>
            <span class="muted"> · {{ designReadonly ? '只读查看' : '可编辑草稿' }}</span>
          </div>
          <el-radio-group
            v-if="sourceSwitchable"
            v-model="designSource"
            size="small"
            @change="onDesignSourceChange"
          >
            <el-radio-button value="published">
              已发布{{ current?.publishedVersionNo != null ? ` v${current.publishedVersionNo}` : '' }}
            </el-radio-button>
            <el-radio-button value="draft">
              草稿{{ current?.draftVersionNo != null ? ` v${current.draftVersionNo}` : '' }}
            </el-radio-button>
          </el-radio-group>
        </div>
        <el-alert
          v-if="designReadonly"
          class="preview-alert"
          type="info"
          :closable="false"
          show-icon
          :title="readonlyHint"
        />
        <el-steps
          v-if="sortedStages.length"
          :active="Math.max(sortedStages.length - 1, 0)"
          align-center
          class="flow-preview-steps"
        >
          <el-step
            v-for="s in sortedStages"
            :key="s.code"
            :title="s.name || s.code"
            :description="stageTypeLabel(s.type)"
          />
        </el-steps>
        <el-empty v-else description="该版本暂无阶段" :image-size="48" />
        <ul v-if="transitions.length" class="edge-preview">
          <li v-for="(t, idx) in transitions" :key="idx">
            <span>{{ stageNameByCode(t.from) }} → {{ stageNameByCode(t.to) }}</span>
            <el-tag size="small" effect="plain">{{ edgeTypeLabel(t.type) }}</el-tag>
            <el-tag size="small" effect="plain">{{ triggerLabel(t.trigger) }}</el-tag>
            <el-tag v-if="t.approvalRequired" size="small" type="warning" effect="plain">需审批</el-tag>
            <span class="muted">{{ transitionWho(t) }}</span>
          </li>
        </ul>
        <div v-if="designReadonly && can('system.workflows.edit') && loadedVersion" class="preview-actions">
          <el-button type="primary" plain size="small" @click="onFork(loadedVersion)">基于此版本新建草稿</el-button>
        </div>
      </el-card>

      <div class="design-grid">
        <el-card shadow="never">
          <template #header>
            <div class="card-head">
              <span>阶段</span>
              <div v-if="!designReadonly && can('system.workflows.edit')" class="card-head-actions">
                <el-button size="small" @click="applyFullStageExample">填入完整示例</el-button>
                <el-button size="small" @click="addStage">+ 新增阶段</el-button>
              </div>
            </div>
          </template>
          <el-table :data="stages" size="small" stripe>
            <el-table-column label="序" width="70">
              <template #default="{ row }">
                <el-input-number
                  v-model="row.sortOrder"
                  :min="1"
                  :controls="false"
                  size="small"
                  style="width:56px"
                  :disabled="designReadonly"
                />
              </template>
            </el-table-column>
            <el-table-column label="编码" width="120">
              <template #default="{ row }"><el-input v-model="row.code" size="small" :disabled="designReadonly" /></template>
            </el-table-column>
            <el-table-column label="阶段" min-width="120">
              <template #default="{ row }"><el-input v-model="row.name" size="small" :disabled="designReadonly" /></template>
            </el-table-column>
            <el-table-column label="类型" width="140">
              <template #default="{ row }">
                <el-select v-model="row.type" size="small" style="width:100%" :disabled="designReadonly">
                  <el-option v-for="t in STAGE_TYPES" :key="t.value" :label="t.label" :value="t.value" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="允许转派" width="100">
              <template #default="{ row }">
                <el-switch v-model="row.allowReassign" size="small" :disabled="designReadonly" />
              </template>
            </el-table-column>
            <el-table-column v-if="!designReadonly" label="" width="60">
              <template #default="{ $index }">
                <el-button v-if="can('system.workflows.edit')" link type="danger" @click="stages.splice($index, 1)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>

        <el-card shadow="never">
          <template #header>
            <div class="card-head">
              <span>流转边</span>
              <el-button
                v-if="!designReadonly && can('system.workflows.edit')"
                size="small"
                @click="addTransition"
              >+ 新增流转</el-button>
            </div>
          </template>
          <p class="muted tight">允许角色为空则不限制；开启审批须配置审批人。</p>
          <el-table :data="transitions" size="small" stripe>
            <el-table-column label="源" width="130" fixed>
              <template #default="{ row }">
                <el-select v-model="row.from" size="small" filterable style="width:100%" :disabled="designReadonly">
                  <el-option
                    v-for="s in stages"
                    :key="s.code"
                    :label="stageOptionLabel(s)"
                    :value="s.code"
                  />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="目标" width="130" fixed>
              <template #default="{ row }">
                <el-select v-model="row.to" size="small" filterable style="width:100%" :disabled="designReadonly">
                  <el-option
                    v-for="s in stages"
                    :key="s.code"
                    :label="stageOptionLabel(s)"
                    :value="s.code"
                  />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="类型" width="90">
              <template #default="{ row }">
                <el-select v-model="row.type" size="small" style="width:100%" :disabled="designReadonly">
                  <el-option v-for="t in EDGE_TYPES" :key="t.value" :label="t.label" :value="t.value" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="触发" width="110">
              <template #default="{ row }">
                <el-select v-model="row.trigger" size="small" style="width:100%" :disabled="designReadonly">
                  <el-option v-for="t in TRIGGERS" :key="t.value" :label="t.label" :value="t.value" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="允许角色" min-width="180">
              <template #default="{ row }">
                <el-select
                  v-model="row.allowedRoleCodes"
                  multiple
                  collapse-tags
                  collapse-tags-tooltip
                  clearable
                  filterable
                  size="small"
                  placeholder="不限制"
                  style="width:100%"
                  :disabled="designReadonly"
                >
                  <el-option v-for="r in roles" :key="r.code" :label="r.name" :value="r.code" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="审批" width="64">
              <template #default="{ row }"><el-switch v-model="row.approvalRequired" size="small" :disabled="designReadonly" /></template>
            </el-table-column>
            <el-table-column label="审批模式" width="100">
              <template #default="{ row }">
                <el-select
                  v-model="row.approvalMode"
                  size="small"
                  :disabled="designReadonly || !row.approvalRequired"
                  style="width:100%"
                >
                  <el-option label="或签" value="ANY" />
                  <el-option label="会签" value="ALL" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="审批角色" min-width="160">
              <template #default="{ row }">
                <el-select
                  v-model="row.approverRoleCodes"
                  multiple
                  collapse-tags
                  collapse-tags-tooltip
                  clearable
                  filterable
                  size="small"
                  :disabled="designReadonly || !row.approvalRequired"
                  placeholder="—"
                  style="width:100%"
                >
                  <el-option v-for="r in roles" :key="r.code" :label="r.name" :value="r.code" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="审批用户" min-width="160">
              <template #default="{ row }">
                <el-select
                  v-model="row.approverUserIds"
                  multiple
                  collapse-tags
                  collapse-tags-tooltip
                  clearable
                  filterable
                  size="small"
                  :disabled="designReadonly || !row.approvalRequired"
                  placeholder="—"
                  style="width:100%"
                >
                  <el-option
                    v-for="u in users"
                    :key="u.id"
                    :label="userOptionLabel(u)"
                    :value="u.id"
                  />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="条件" min-width="90">
              <template #default="{ row }"><el-input v-model="row.condition" size="small" placeholder="—" :disabled="designReadonly" /></template>
            </el-table-column>
            <el-table-column label="备注" width="96">
              <template #default="{ row }">
                <el-select v-model="row.remarkRequired" size="small" style="width:100%" :disabled="designReadonly">
                  <el-option v-for="t in REQ_OPTS" :key="t" :label="reqLabel(t)" :value="t" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="附件" width="96">
              <template #default="{ row }">
                <el-select v-model="row.attachmentRequired" size="small" style="width:100%" :disabled="designReadonly">
                  <el-option v-for="t in REQ_OPTS" :key="t" :label="reqLabel(t)" :value="t" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column v-if="!designReadonly" label="" width="64" fixed="right">
              <template #default="{ $index }">
                <el-button v-if="can('system.workflows.edit')" link type="danger" @click="transitions.splice($index, 1)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </div>
      <div v-if="!designReadonly && can('system.workflows.edit')" class="design-actions">
        <span class="design-actions-hint">改阶段/流转后先保存草稿，再到「版本」里发布才会生效。</span>
        <el-button type="primary" :loading="savingDraft" @click="saveDraft">保存草稿</el-button>
      </div>
    </div>

    <!-- 版本 -->
    <el-card v-show="activeTab === 'versions'" shadow="never" v-loading="versionsLoading">
      <el-table :data="versions" stripe>
        <el-table-column label="版本" width="90">
          <template #default="{ row }">v{{ row.versionNo }}</template>
        </el-table-column>
        <el-table-column label="状态" width="110">
          <template #default="{ row }">{{ statusLabel(row.status) }}</template>
        </el-table-column>
        <el-table-column label="发布时间" min-width="160">
          <template #default="{ row }">{{ formatDateTime(row.publishedAt) }}</template>
        </el-table-column>
        <el-table-column prop="stageCount" label="阶段数" width="90" />
        <el-table-column
          label="操作"
          :width="36 + (1 + (can('system.workflows.edit') ? 2 : 0) + (can('system.workflows.publish') ? 1 : 0)) * 28"
        >
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp tip="查看" :icon="View" @click="viewVersion(row)" />
              <RowOp
                v-if="can('system.workflows.edit')"
                :tip="row.status === 'DRAFT' ? '继续编辑' : '当前状态不能继续编辑'"
                :icon="Notebook"
                :disabled="row.status !== 'DRAFT'"
                @click="editDraft"
              />
              <RowOp
                v-if="can('system.workflows.publish')"
                :tip="row.status === 'DRAFT' ? '发布' : '当前状态不能发布'"
                :icon="Promotion"
                :disabled="row.status !== 'DRAFT'"
                @click="onPublish(row)"
              />
              <RowOp
                v-if="can('system.workflows.edit')"
                :tip="row.status !== 'DRAFT' ? '基于新建草稿' : '当前状态不能基于新建草稿'"
                :icon="DocumentCopy"
                :disabled="row.status === 'DRAFT'"
                @click="onFork(row)"
              />
            </div>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 绑定规则 -->
    <el-card v-show="activeTab === 'rules'" shadow="never" v-loading="rulesLoading">
      <div class="rules-toolbar">
        <span class="muted">按工具类型 / 部门绑定</span>
        <el-button v-if="can('system.workflows.rules')" type="primary" @click="openCreateRule">新建绑定规则</el-button>
      </div>
      <el-table :data="rules" stripe>
        <el-table-column prop="name" label="规则" min-width="140" />
        <el-table-column label="工具类型" width="140">
          <template #default="{ row }">{{ toolTypeLabel(row.toolTypeCode) }}</template>
        </el-table-column>
        <el-table-column label="部门" width="140">
          <template #default="{ row }">{{ row.orgUnitName || '（不限）' }}</template>
        </el-table-column>
        <el-table-column prop="workflowName" label="流程" min-width="140" />
        <el-table-column prop="priority" label="优先级" width="90" />
        <el-table-column label="状态" width="80">
          <template #default="{ row }">{{ row.enabled ? '启用' : '停用' }}</template>
        </el-table-column>
        <el-table-column v-if="can('system.workflows.rules')" label="操作" width="92" fixed="right">
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp tip="编辑" :icon="EditPen" @click="openEditRule(row)" />
              <RowOp tip="删除" :icon="Delete" type="danger" @click="onDeleteRule(row)" />
            </div>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 新建/编辑流程 -->
    <el-dialog v-model="flowDlg" :title="editingFlow ? '编辑流程' : '新建流程'" width="480px" destroy-on-close>
      <el-form label-position="top">
        <el-form-item v-if="!editingFlow" label="流程编码" required>
          <el-input v-model="flowForm.code" placeholder="如 STD_DISPOSITION" />
        </el-form-item>
        <el-form-item label="流程名称" required>
          <el-input v-model="flowForm.name" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="flowForm.description" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="flowForm.enabled" />
        </el-form-item>
        <el-form-item label="设为默认流程">
          <el-switch v-model="flowForm.isDefault" />
        </el-form-item>
        <el-form-item label="允许流转附件">
          <el-switch v-model="flowForm.allowTransitionAttachment" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="flowDlg = false">取消</el-button>
        <el-button type="primary" :loading="savingFlow" @click="saveFlow">保存</el-button>
      </template>
    </el-dialog>

    <!-- 绑定规则 -->
    <el-dialog v-model="ruleDlg" :title="editingRule ? '编辑绑定规则' : '新建绑定规则'" width="480px" destroy-on-close>
      <el-form label-position="top">
        <el-form-item label="规则名称" required>
          <el-input v-model="ruleForm.name" />
        </el-form-item>
        <el-form-item label="工具类型">
          <el-select v-model="ruleForm.toolTypeCode" clearable placeholder="不限" style="width:100%">
            <el-option v-for="s in sourceTypes" :key="s.code" :label="s.name" :value="s.code" />
          </el-select>
        </el-form-item>
        <el-form-item label="部门">
          <el-select v-model="ruleForm.orgUnitId" clearable filterable placeholder="不限" style="width:100%">
            <el-option v-for="o in orgs" :key="o.id" :label="o.name" :value="o.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="流程" required>
          <el-select v-model="ruleForm.workflowId" style="width:100%">
            <el-option v-for="f in flows" :key="f.id" :label="f.name" :value="f.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="优先级（越小越优先）">
          <el-input-number v-model="ruleForm.priority" :min="1" :max="9999" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="ruleForm.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDlg = false">取消</el-button>
        <el-button type="primary" :loading="savingRule" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, DocumentCopy, EditPen, Notebook, Promotion, SetUp, View } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createWorkflow,
  createWorkflowBindingRule,
  deleteWorkflow,
  deleteWorkflowBindingRule,
  forkWorkflowDraft,
  getWorkflowDraft,
  getWorkflowVersion,
  listWorkflowBindingRules,
  listWorkflows,
  listWorkflowVersions,
  publishWorkflowVersion,
  saveWorkflowDraft,
  updateWorkflow,
  updateWorkflowBindingRule,
  type WorkflowBindingRule,
  type WorkflowStage,
  type WorkflowSummary,
  type WorkflowTransition,
  type WorkflowVersion,
} from '@/api/workflow'
import { listSourceTypes, type SourceType } from '@/api/asset'
import { listOrgUnits, listRoles, listUsers, type OrgUnit, type Role, type SysUser } from '@/api/system'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'
import { formatUserLabel } from '@/utils/user'

const STAGE_TYPES = [
  { value: 'INITIAL', label: '初始' },
  { value: 'IN_PROGRESS', label: '处理中' },
  { value: 'TERMINAL', label: '终态' },
  { value: 'ABNORMAL_TERMINAL', label: '异常终态' },
]
const EDGE_TYPES = [
  { value: 'FORWARD', label: '推进' },
  { value: 'BACKWARD', label: '回退' },
  { value: 'ABNORMAL', label: '异常' },
]
const TRIGGERS = [
  { value: 'MANUAL', label: '人工' },
  { value: 'RESCAN_PASS', label: '复扫通过' },
  { value: 'RESCAN_FAIL', label: '复扫失败' },
]
const REQ_OPTS = ['NONE', 'OPTIONAL', 'REQUIRED']

const { can } = usePermission()
const activeTab = ref('flows')
const loading = ref(false)
const flows = ref<WorkflowSummary[]>([])
const currentId = ref<number | null>(null)
const current = computed(() => flows.value.find((f) => f.id === currentId.value) || null)

const draftLoading = ref(false)
const savingDraft = ref(false)
const draftVersionId = ref<number | null>(null)
const loadedVersion = ref<WorkflowVersion | null>(null)
const designSource = ref<'published' | 'draft'>('published')
const pendingVersionId = ref<number | null>(null)
const stages = ref<WorkflowStage[]>([])
const transitions = ref<WorkflowTransition[]>([])

const designReadonly = computed(
  () => !can('system.workflows.edit') || loadedVersion.value?.status !== 'DRAFT',
)
const sourceSwitchable = computed(
  () => !!current.value?.publishedVersionId && !!current.value?.draftVersionId,
)
const sortedStages = computed(() =>
  [...stages.value].sort((a, b) => (a.sortOrder || 0) - (b.sortOrder || 0)),
)
const designTitle = computed(() => {
  const v = loadedVersion.value
  if (!v) return '流程详情'
  const st = statusLabel(v.status)
  return `${st} v${v.versionNo}`
})
const readonlyHint = computed(() => {
  if (loadedVersion.value?.status === 'PUBLISHED') {
    return current.value?.draftVersionId
      ? '已发布版本，只读。改草稿后需重新发布。'
      : '已发布版本，只读。请新建草稿。'
  }
  if (loadedVersion.value?.status === 'ARCHIVED') {
    return '历史版本，只读。'
  }
  return '只读。'
})

const versionsLoading = ref(false)
const versions = ref<WorkflowVersion[]>([])

const rulesLoading = ref(false)
const rules = ref<WorkflowBindingRule[]>([])
const sourceTypes = ref<SourceType[]>([])
const orgs = ref<OrgUnit[]>([])
const roles = ref<Role[]>([])
const users = ref<SysUser[]>([])

const flowDlg = ref(false)
const savingFlow = ref(false)
const editingFlow = ref<WorkflowSummary | null>(null)
const flowForm = reactive({
  code: '',
  name: '',
  description: '',
  enabled: true,
  isDefault: false,
  allowTransitionAttachment: true,
})

const ruleDlg = ref(false)
const savingRule = ref(false)
const editingRule = ref<WorkflowBindingRule | null>(null)
const ruleForm = reactive({
  name: '',
  toolTypeCode: null as string | null,
  orgUnitId: undefined as number | undefined,
  workflowId: undefined as number | undefined,
  priority: 100,
  enabled: true,
})

function reqLabel(v: string) {
  if (v === 'REQUIRED') return '必填'
  if (v === 'OPTIONAL') return '可选'
  return '不允许'
}

function statusLabel(s: string) {
  if (s === 'DRAFT') return '草稿'
  if (s === 'PUBLISHED') return '已发布'
  if (s === 'ARCHIVED') return '已归档'
  return s
}

function stageOptionLabel(s: WorkflowStage) {
  return s.name ? `${s.name}（${s.code}）` : s.code
}

function userOptionLabel(u: SysUser) {
  return formatUserLabel(u)
}

function toolTypeLabel(code?: string | null) {
  if (!code) return '（不限）'
  const hit = sourceTypes.value.find((s) => s.code === code)
  return hit?.name || code
}

function ensureTransitionFields(list: WorkflowTransition[]) {
  for (const t of list) {
    if (!Array.isArray(t.allowedRoleCodes)) t.allowedRoleCodes = []
    if (!Array.isArray(t.approverRoleCodes)) t.approverRoleCodes = []
    if (!Array.isArray(t.approverUserIds)) t.approverUserIds = []
    if (!t.approvalMode) t.approvalMode = 'ANY'
    if (t.approvalRequired == null) t.approvalRequired = false
  }
}

/** 将英文占位阶段名归一为中文展示名 */
function normalizeStageNames(list: WorkflowStage[]) {
  const map: Record<string, string> = {
    PENDING: '待确认',
    FIXING: '修复中',
    VERIFIED: '已验证',
    CLOSED: '已关闭',
    FALSE_POSITIVE: '误报',
  }
  for (const s of list) {
    const expected = map[s.code]
    if (!expected) continue
    const n = (s.name || '').trim()
    if (!n || /^[a-z0-9_\-\s]+$/i.test(n) || n === s.code) {
      s.name = expected
    }
  }
}

async function loadActorOptions() {
  if (roles.value.length && users.value.length) return
  try {
    const [r, u] = await Promise.all([listRoles(), listUsers()])
    roles.value = r.data
    users.value = u.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function loadFlows() {
  loading.value = true
  try {
    flows.value = (await listWorkflows()).data
    if (currentId.value == null && flows.value.length) {
      currentId.value = flows.value[0].id
    } else if (currentId.value != null && !flows.value.some((f) => f.id === currentId.value)) {
      currentId.value = flows.value[0]?.id ?? null
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function stageTypeLabel(type?: string) {
  return STAGE_TYPES.find((t) => t.value === type)?.label || type || '-'
}

function edgeTypeLabel(type?: string) {
  return EDGE_TYPES.find((t) => t.value === type)?.label || type || '-'
}

function triggerLabel(trigger?: string) {
  return TRIGGERS.find((t) => t.value === trigger)?.label || trigger || '-'
}

function stageNameByCode(code?: string) {
  const hit = stages.value.find((s) => s.code === code)
  return hit ? `${hit.name || hit.code}` : code || '-'
}

function transitionWho(t: WorkflowTransition) {
  const rolesText = (t.allowedRoleCodes || [])
    .map((c) => roles.value.find((r) => r.code === c)?.name || c)
    .filter(Boolean)
  const approverRoles = (t.approverRoleCodes || [])
    .map((c) => roles.value.find((r) => r.code === c)?.name || c)
    .filter(Boolean)
  const approverUsers = (t.approverUserIds || [])
    .map((id) => {
      const u = users.value.find((x) => x.id === id)
      return u ? formatUserLabel(u) : `#${id}`
    })
  const parts: string[] = []
  if (rolesText.length) parts.push(`可由 ${rolesText.join('、')} 推进`)
  else parts.push('不限制推进角色')
  if (t.approvalRequired) {
    const who = [...approverRoles, ...approverUsers]
    parts.push(who.length ? `审批人 ${who.join('、')}` : '需审批（未配置审批人）')
  }
  return parts.join(' · ')
}

function applySnapshot(data: WorkflowVersion) {
  loadedVersion.value = data
  draftVersionId.value = data.status === 'DRAFT' ? data.id : null
  stages.value = structuredClone(data.snapshot?.stages || [])
  transitions.value = structuredClone(data.snapshot?.transitions || [])
  normalizeStageNames(stages.value)
  ensureTransitionFields(transitions.value)
}

async function loadDesign() {
  if (!currentId.value) return
  draftLoading.value = true
  try {
    await loadActorOptions()
    const explicitId = pendingVersionId.value
    pendingVersionId.value = null
    let data: WorkflowVersion
    if (explicitId) {
      data = (await getWorkflowVersion(currentId.value, explicitId)).data
    } else if (designSource.value === 'published' && current.value?.publishedVersionId) {
      data = (await getWorkflowVersion(currentId.value, current.value.publishedVersionId)).data
    } else if (current.value?.draftVersionId) {
      data = (await getWorkflowDraft(currentId.value)).data
    } else if (current.value?.publishedVersionId) {
      data = (await getWorkflowVersion(currentId.value, current.value.publishedVersionId)).data
    } else {
      throw new Error('当前流程没有可查看的版本')
    }
    applySnapshot(data)
  } catch (e) {
    stages.value = []
    transitions.value = []
    loadedVersion.value = null
    draftVersionId.value = null
    ElMessage.warning((e as Error).message)
  } finally {
    draftLoading.value = false
  }
}

async function onDesignSourceChange() {
  pendingVersionId.value = null
  await loadDesign()
}

async function loadVersions() {
  if (!currentId.value) return
  versionsLoading.value = true
  try {
    versions.value = (await listWorkflowVersions(currentId.value)).data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    versionsLoading.value = false
  }
}

async function loadRules() {
  rulesLoading.value = true
  try {
    const [r, s, o] = await Promise.all([listWorkflowBindingRules(), listSourceTypes(), listOrgUnits()])
    rules.value = r.data
    sourceTypes.value = s.data
    orgs.value = o.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    rulesLoading.value = false
  }
}

function viewFlow(row: WorkflowSummary) {
  pendingVersionId.value = row.publishedVersionId || row.draftVersionId || null
  designSource.value = row.publishedVersionId ? 'published' : 'draft'
  currentId.value = row.id
  if (activeTab.value === 'design') loadDesign()
  else activeTab.value = 'design'
}

function designFlow(row: WorkflowSummary) {
  pendingVersionId.value = row.draftVersionId || row.publishedVersionId || null
  designSource.value = row.draftVersionId ? 'draft' : 'published'
  currentId.value = row.id
  if (activeTab.value === 'design') loadDesign()
  else activeTab.value = 'design'
}

function viewVersion(row: WorkflowVersion) {
  pendingVersionId.value = row.id
  designSource.value = row.status === 'DRAFT' ? 'draft' : 'published'
  if (activeTab.value === 'design') loadDesign()
  else activeTab.value = 'design'
}

function openCreateFlow() {
  editingFlow.value = null
  Object.assign(flowForm, {
    code: '',
    name: '',
    description: '',
    enabled: true,
    isDefault: false,
    allowTransitionAttachment: true,
  })
  flowDlg.value = true
}

function openEditFlow(row: WorkflowSummary) {
  editingFlow.value = row
  Object.assign(flowForm, {
    code: row.code,
    name: row.name,
    description: row.description || '',
    enabled: row.enabled,
    isDefault: row.isDefault,
    allowTransitionAttachment: row.allowTransitionAttachment,
  })
  flowDlg.value = true
}

async function saveFlow() {
  if (!flowForm.name.trim() || (!editingFlow.value && !flowForm.code.trim())) {
    ElMessage.warning('请填写编码与名称')
    return
  }
  savingFlow.value = true
  try {
    if (editingFlow.value) {
      await updateWorkflow(editingFlow.value.id, { ...flowForm })
    } else {
      const { data } = await createWorkflow({ ...flowForm })
      currentId.value = data.id
    }
    ElMessage.success('已保存')
    flowDlg.value = false
    await loadFlows()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    savingFlow.value = false
  }
}

async function onDeleteFlow(row: WorkflowSummary) {
  if (flows.value.length <= 1) {
    ElMessage.warning('至少保留一条流程')
    return
  }
  if (row.isDefault) {
    ElMessage.warning('请先指定其他默认流程后再删除')
    return
  }
  try {
    await ElMessageBox.confirm(`删除流程「${row.name}」？绑定规则将一并删除。`, '删除')
    await deleteWorkflow(row.id)
    ElMessage.success('已删除')
    if (currentId.value === row.id) {
      currentId.value = null
    }
    await loadFlows()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error((e as Error).message)
  }
}

function addStage() {
  stages.value.push({
    code: `STAGE_${stages.value.length + 1}`,
    name: '新阶段',
    sortOrder: stages.value.length + 1,
    type: 'IN_PROGRESS',
    allowReassign: true,
  })
}

/** 标准处置流程：待确认 → 修复中 → 已验证 → 已关闭 / 误报（含允许角色与审批人示例） */
function applyFullStageExample() {
  stages.value = [
    { code: 'PENDING', name: '待确认', sortOrder: 1, type: 'INITIAL', allowReassign: true },
    { code: 'FIXING', name: '修复中', sortOrder: 2, type: 'IN_PROGRESS', allowReassign: true },
    { code: 'VERIFIED', name: '已验证', sortOrder: 3, type: 'IN_PROGRESS', allowReassign: false },
    { code: 'CLOSED', name: '已关闭', sortOrder: 4, type: 'TERMINAL', allowReassign: false },
    { code: 'FALSE_POSITIVE', name: '误报', sortOrder: 5, type: 'ABNORMAL_TERMINAL', allowReassign: false },
  ]
  transitions.value = [
    {
      from: 'PENDING',
      to: 'FIXING',
      type: 'FORWARD',
      trigger: 'MANUAL',
      condition: '',
      allowedRoleCodes: ['APP_OWNER', 'PLATFORM_ADMIN'],
      approvalRequired: false,
      approvalMode: 'ANY',
      approverRoleCodes: [],
      approverUserIds: [],
      remarkRequired: 'OPTIONAL',
      attachmentRequired: 'NONE',
    },
    {
      from: 'FIXING',
      to: 'VERIFIED',
      type: 'FORWARD',
      trigger: 'MANUAL',
      condition: '',
      allowedRoleCodes: ['APP_OWNER', 'SUBSYSTEM_OWNER', 'PLATFORM_ADMIN'],
      approvalRequired: false,
      approvalMode: 'ANY',
      approverRoleCodes: [],
      approverUserIds: [],
      remarkRequired: 'OPTIONAL',
      attachmentRequired: 'OPTIONAL',
    },
    {
      from: 'VERIFIED',
      to: 'CLOSED',
      type: 'FORWARD',
      trigger: 'RESCAN_PASS',
      condition: '',
      allowedRoleCodes: [],
      approvalRequired: false,
      approvalMode: 'ANY',
      approverRoleCodes: [],
      approverUserIds: [],
      remarkRequired: 'NONE',
      attachmentRequired: 'NONE',
    },
    {
      from: 'VERIFIED',
      to: 'FIXING',
      type: 'BACKWARD',
      trigger: 'RESCAN_FAIL',
      condition: '',
      allowedRoleCodes: ['PLATFORM_ADMIN'],
      approvalRequired: true,
      approvalMode: 'ANY',
      approverRoleCodes: ['PLATFORM_ADMIN'],
      approverUserIds: [],
      remarkRequired: 'REQUIRED',
      attachmentRequired: 'REQUIRED',
    },
    {
      from: 'PENDING',
      to: 'FALSE_POSITIVE',
      type: 'ABNORMAL',
      trigger: 'MANUAL',
      condition: '',
      allowedRoleCodes: ['PLATFORM_ADMIN'],
      approvalRequired: true,
      approvalMode: 'ANY',
      approverRoleCodes: ['PLATFORM_ADMIN'],
      approverUserIds: [],
      remarkRequired: 'REQUIRED',
      attachmentRequired: 'OPTIONAL',
    },
  ]
  ElMessage.success('已填入示例')
}

function addTransition() {
  const from = stages.value[0]?.code || ''
  const to = stages.value[1]?.code || from
  transitions.value.push({
    from,
    to,
    type: 'FORWARD',
    trigger: 'MANUAL',
    condition: '',
    allowedRoleCodes: [],
    approvalRequired: false,
    approvalMode: 'ANY',
    approverRoleCodes: [],
    approverUserIds: [],
    remarkRequired: 'OPTIONAL',
    attachmentRequired: 'NONE',
  })
}

function validateTransitionsForSave(): string | null {
  for (const t of transitions.value) {
    if (!t.approvalRequired) continue
    const hasRole = (t.approverRoleCodes || []).length > 0
    const hasUser = (t.approverUserIds || []).length > 0
    if (!hasRole && !hasUser) {
      return `流转「${t.from} → ${t.to}」已开启审批，请配置审批角色或审批用户`
    }
  }
  return null
}

async function saveDraft() {
  if (!currentId.value) return
  const err = validateTransitionsForSave()
  if (err) {
    ElMessage.warning(err)
    return
  }
  savingDraft.value = true
  try {
    ensureTransitionFields(transitions.value)
    await saveWorkflowDraft(currentId.value, {
      stages: stages.value,
      transitions: transitions.value,
    })
    ElMessage.success('草稿已保存')
    await loadFlows()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    savingDraft.value = false
  }
}

function editDraft() {
  designSource.value = 'draft'
  pendingVersionId.value = current.value?.draftVersionId || null
  if (activeTab.value === 'design') loadDesign()
  else activeTab.value = 'design'
}

async function onPublish(row: WorkflowVersion) {
  if (!currentId.value) return
  try {
    await ElMessageBox.confirm(`确认发布 v${row.versionNo}？发布后将成为当前生效版本。`, '发布版本')
    await publishWorkflowVersion(currentId.value, row.id)
    ElMessage.success('已发布')
    await Promise.all([loadFlows(), loadVersions()])
  } catch (e) {
    if (e !== 'cancel') ElMessage.error((e as Error).message)
  }
}

async function onFork(row: WorkflowVersion) {
  if (!currentId.value) return
  try {
    await forkWorkflowDraft(currentId.value, row.id)
    ElMessage.success('已创建草稿')
    await Promise.all([loadFlows(), loadVersions()])
    designSource.value = 'draft'
    pendingVersionId.value = current.value?.draftVersionId || null
    if (activeTab.value === 'design') await loadDesign()
    else activeTab.value = 'design'
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function openCreateRule() {
  editingRule.value = null
  Object.assign(ruleForm, {
    name: '',
    toolTypeCode: null,
    orgUnitId: undefined,
    workflowId: flows.value[0]?.id,
    priority: 100,
    enabled: true,
  })
  ruleDlg.value = true
}

function openEditRule(row: WorkflowBindingRule) {
  editingRule.value = row
  Object.assign(ruleForm, {
    name: row.name,
    toolTypeCode: row.toolTypeCode || null,
    orgUnitId: row.orgUnitId ?? undefined,
    workflowId: row.workflowId,
    priority: row.priority,
    enabled: row.enabled,
  })
  ruleDlg.value = true
}

async function saveRule() {
  if (!ruleForm.name.trim() || !ruleForm.workflowId) {
    ElMessage.warning('请填写规则名称与流程')
    return
  }
  savingRule.value = true
  try {
    const body = {
      name: ruleForm.name.trim(),
      toolTypeCode: ruleForm.toolTypeCode,
      orgUnitId: ruleForm.orgUnitId ?? null,
      workflowId: ruleForm.workflowId,
      priority: ruleForm.priority,
      enabled: ruleForm.enabled,
    }
    if (editingRule.value) await updateWorkflowBindingRule(editingRule.value.id, body)
    else await createWorkflowBindingRule(body as { name: string; workflowId: number })
    ElMessage.success('已保存')
    ruleDlg.value = false
    loadRules()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    savingRule.value = false
  }
}

async function onDeleteRule(row: WorkflowBindingRule) {
  try {
    await ElMessageBox.confirm(`删除规则「${row.name}」？`, '删除')
    await deleteWorkflowBindingRule(row.id)
    ElMessage.success('已删除')
    loadRules()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error((e as Error).message)
  }
}

watch(activeTab, (tab) => {
  if (tab === 'design') loadDesign()
  if (tab === 'versions') loadVersions()
  if (tab === 'rules') loadRules()
})

watch(currentId, () => {
  if (activeTab.value === 'versions') loadVersions()
})

onMounted(loadFlows)
</script>

<style scoped>
.wf-tabs {
  margin-bottom: 8px;
}
.ctx-line {
  margin: 0 0 12px;
  font-size: 12px;
  color: #6b7280;
}
.design-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 12px;
}
.preview-card {
  margin-bottom: 12px;
}
.preview-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.preview-alert {
  margin-bottom: 12px;
}
.flow-preview-steps {
  margin: 8px 0 12px;
}
.edge-preview {
  margin: 0;
  padding: 0;
  list-style: none;
}
.edge-preview li {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 6px 0;
  border-top: 1px dashed var(--el-border-color-lighter);
  font-size: 13px;
}
.preview-actions {
  margin-top: 12px;
}
.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.card-head-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}
.design-actions {
  position: sticky;
  bottom: 0;
  z-index: 5;
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
  padding: 10px 12px;
  background: var(--el-bg-color);
  border-top: 1px solid var(--el-border-color-light);
  box-shadow: 0 -6px 12px rgba(0, 0, 0, 0.04);
}
.design-actions-hint {
  margin-right: auto;
  font-size: 12px;
  color: #6b7280;
}
.rules-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
}
.muted {
  font-size: 13px;
  color: #6b7280;
}
.muted.tight {
  margin: 0 0 10px;
  font-size: 12px;
}
</style>
