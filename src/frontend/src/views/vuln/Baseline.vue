<template>
  <div class="page">
    <div class="page-topbar">
      <div class="title-with-help">
        <h1>漏洞基线</h1>
        <el-popover placement="bottom-start" :width="360" trigger="hover">
          <template #reference>
            <button type="button" class="help-btn" aria-label="基线说明">
              <el-icon :size="16"><QuestionFilled /></el-icon>
            </button>
          </template>
          <div class="help-pop">
            <p>已纳入基线的漏洞不进入待跟踪、待处置。扫描记录仍会保留。设为失效后，漏洞详情不再显示「基线」。</p>
          </div>
        </el-popover>
      </div>
      <div class="toolbar-actions">
        <el-button v-if="can('vuln.baseline.manage')" type="primary" @click="openCreate">新建基线</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card filter-card" style="margin-bottom: 12px">
        <el-form inline @submit.prevent>
          <el-form-item label="关键词">
            <el-input v-model="filters.keyword" clearable placeholder="基线名称" @keyup.enter="search" />
          </el-form-item>
          <el-form-item label="状态">
            <el-select v-model="filters.status" clearable placeholder="全部" style="width: 130px">
              <el-option label="生效中" value="ACTIVE" />
              <el-option label="失效" value="DISABLED" />
            </el-select>
          </el-form-item>
          <el-form-item label="范围类型">
            <el-select
              v-model="filters.scopeType"
              clearable
              placeholder="全部"
              style="width: 140px"
              @change="onFilterScopeTypeChange"
            >
              <el-option label="应用系统" value="APP_SYSTEM" />
              <el-option label="系统模块" value="APP_SUBSYSTEM" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="filters.scopeType === 'APP_SYSTEM'" label="应用系统">
            <el-select v-model="filters.scopeId" clearable filterable placeholder="全部" style="width: 200px">
              <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
          <template v-else-if="filters.scopeType === 'APP_SUBSYSTEM'">
            <el-form-item label="应用系统">
              <el-select
                v-model="filters.parentSystemId"
                clearable
                filterable
                placeholder="筛选系统模块"
                style="width: 180px"
                @change="filters.scopeId = undefined"
              >
                <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
              </el-select>
            </el-form-item>
            <el-form-item label="系统模块">
              <el-select v-model="filters.scopeId" clearable filterable placeholder="全部" style="width: 200px">
                <el-option v-for="s in filterSubsystems" :key="s.id" :label="s.name" :value="s.id" />
              </el-select>
            </el-form-item>
          </template>
          <el-form-item>
            <el-button type="primary" @click="search">查询</el-button>
            <el-button @click="reset">重置</el-button>
          </el-form-item>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <el-table :data="rows" v-loading="loading" stripe border>
          <el-table-column prop="id" label="ID" width="72" />
          <el-table-column prop="name" label="名称" min-width="160" show-overflow-tooltip />
          <el-table-column label="范围" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">{{ scopeLabel(row) }}</template>
          </el-table-column>
          <el-table-column prop="activeItemCount" label="成员数" width="90" />
          <el-table-column label="状态" width="90">
            <template #default="{ row }">{{ statusLabel(row.status) }}</template>
          </el-table-column>
          <el-table-column label="创建人员" width="120" show-overflow-tooltip>
            <template #default="{ row }">{{ row.createdByName || '-' }}</template>
          </el-table-column>
          <el-table-column label="创建时间" width="168" show-overflow-tooltip>
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" :width="baselineOpsWidth" :fixed="canManageBaseline ? 'right' : false">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="成员" :icon="User" @click="openDetail(row)" />
                <RowOp v-if="canManageBaseline" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
                <RowOp v-if="canManageBaseline" tip="删除" :icon="Delete" type="danger" @click="onDelete(row)" />
              </div>
            </template>
          </el-table-column>
        </el-table>
        <div class="pager">
          <el-pagination
            background
            layout="total, prev, pager, next"
            :total="total"
            :page-size="size"
            :current-page="page + 1"
            @current-change="(p: number) => { page = p - 1; load() }"
          />
        </div>
      </el-card>
    </div>

    <el-dialog v-model="formDlg" :title="editingId ? '编辑基线' : '新建基线'" width="520px" destroy-on-close>
      <el-form label-width="110px">
        <el-form-item label="名称" required>
          <el-input v-model="form.name" placeholder="基线名称" />
        </el-form-item>
        <el-form-item label="范围类型" required>
          <el-select v-model="form.scopeType" style="width: 100%" @change="onScopeTypeChange">
            <el-option label="应用系统" value="APP_SYSTEM" />
            <el-option label="系统模块" value="APP_SUBSYSTEM" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.scopeType === 'APP_SYSTEM'" label="应用系统" required>
          <el-select v-model="form.scopeId" filterable placeholder="请选择应用系统" style="width: 100%">
            <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <template v-else>
          <el-form-item label="应用系统" required>
            <el-select
              v-model="form.parentSystemId"
              filterable
              clearable
              placeholder="先选系统（可筛选系统模块）"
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
        <el-form-item label="状态" required>
          <el-select v-model="form.status" style="width: 100%">
            <el-option label="生效中" value="ACTIVE" />
            <el-option label="失效" value="DISABLED" />
          </el-select>
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="formDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitForm">{{ editingId ? '保存' : '创建' }}</el-button>
      </template>
    </el-dialog>

    <el-drawer v-model="detailDlg" :title="detailBaseline ? `基线成员 · ${detailBaseline.name}` : '成员'" size="720px">
      <div v-if="detailBaseline" class="drawer-body">
        <p v-if="can('vuln.baseline.manage') && detailBaseline.status !== 'DISABLED'" class="drawer-tip">
          请在「漏洞列表」勾选后点「加入基线」，或在漏洞详情中加入；此处可查看成员并移出。
        </p>
        <p v-else-if="detailBaseline.status === 'DISABLED'" class="drawer-tip">
          当前基线已失效，成员不再享受待跟踪豁免，漏洞详情也不再显示「基线」标签。
        </p>
        <el-table :data="items" v-loading="itemsLoading" stripe border size="small" max-height="520">
          <el-table-column prop="vulnerabilityId" label="漏洞" width="88">
            <template #default="{ row }">
              <el-button link type="primary" @click="$router.push(`/vulnerabilities/${row.vulnerabilityId}`)">
                查看
              </el-button>
            </template>
          </el-table-column>
          <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
          <el-table-column prop="planFixAt" label="计划修复" width="120" />
          <el-table-column prop="planNote" label="计划说明" min-width="120" show-overflow-tooltip />
          <el-table-column label="操作" width="64" v-if="can('vuln.baseline.manage')">
            <template #default="{ row }">
              <RowOp tip="移出" :icon="Remove" type="danger" @click="onRemoveItem(row)" />
            </template>
          </el-table-column>
        </el-table>
        <div class="pager">
          <el-pagination
            background
            small
            layout="total, prev, pager, next"
            :total="itemsTotal"
            :page-size="itemsSize"
            :current-page="itemsPage + 1"
            @current-change="(p: number) => { itemsPage = p - 1; loadItems() }"
          />
        </div>
      </div>
    </el-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, EditPen, QuestionFilled, Remove, User } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createBaseline,
  deleteBaseline,
  listBaselineItems,
  listBaselines,
  removeBaselineItem,
  updateBaseline,
  type VulnBaseline,
  type VulnBaselineItem,
} from '@/api/baseline'
import { listAppSubsystems, listAppSystems, type AppSubsystem, type AppSystem } from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'

const { can } = usePermission()
const canManageBaseline = computed(() => can('vuln.baseline.manage'))
const baselineOpsWidth = computed(() => (canManageBaseline.value ? 120 : 64))
const loading = ref(false)
const rows = ref<VulnBaseline[]>([])
const total = ref(0)
const page = ref(0)
const size = 20
const filters = reactive({
  keyword: '',
  status: 'ACTIVE',
  scopeType: '' as '' | 'APP_SYSTEM' | 'APP_SUBSYSTEM',
  scopeId: undefined as number | undefined,
  parentSystemId: undefined as number | undefined,
})

const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])

const formDlg = ref(false)
const editingId = ref<number | null>(null)
const saving = ref(false)
const form = reactive({
  name: '',
  scopeType: 'APP_SYSTEM' as 'APP_SYSTEM' | 'APP_SUBSYSTEM',
  scopeId: undefined as number | undefined,
  parentSystemId: undefined as number | undefined,
  status: 'ACTIVE' as 'ACTIVE' | 'DISABLED',
  description: '',
})

const filteredSubsystems = computed(() => {
  if (!form.parentSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === form.parentSystemId)
})

const filterSubsystems = computed(() => {
  if (!filters.parentSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === filters.parentSystemId)
})

const detailDlg = ref(false)
const detailBaseline = ref<VulnBaseline | null>(null)
const items = ref<VulnBaselineItem[]>([])
const itemsLoading = ref(false)
const itemsTotal = ref(0)
const itemsPage = ref(0)
const itemsSize = 20

function scopeLabel(row: VulnBaseline) {
  const t = row.scopeType === 'APP_SYSTEM' ? '应用系统' : '系统模块'
  const name = row.scopeName || `#${row.scopeId}`
  return `${t} · ${name}`
}

function statusLabel(status?: string) {
  if (status === 'DISABLED') return '失效'
  return '生效中'
}

function onScopeTypeChange() {
  form.scopeId = undefined
  form.parentSystemId = undefined
}

function onFilterScopeTypeChange() {
  filters.scopeId = undefined
  filters.parentSystemId = undefined
}

async function loadAssets() {
  const [sys, sub] = await Promise.all([listAppSystems(), listAppSubsystems()])
  systems.value = sys.data || []
  subsystems.value = sub.data || []
}

async function load() {
  loading.value = true
  try {
    const { data } = await listBaselines({
      page: page.value,
      size,
      keyword: filters.keyword || undefined,
      status: filters.status || undefined,
      scopeType: filters.scopeType || undefined,
      scopeId: filters.scopeId,
    })
    rows.value = data.content || []
    total.value = data.totalElements || 0
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function search() {
  page.value = 0
  load()
}

function reset() {
  filters.keyword = ''
  filters.status = 'ACTIVE'
  filters.scopeType = ''
  filters.scopeId = undefined
  filters.parentSystemId = undefined
  search()
}

function openCreate() {
  editingId.value = null
  form.name = ''
  form.scopeType = 'APP_SYSTEM'
  form.scopeId = undefined
  form.parentSystemId = undefined
  form.status = 'ACTIVE'
  form.description = ''
  formDlg.value = true
}

function openEdit(row: VulnBaseline) {
  editingId.value = row.id
  form.name = row.name
  form.scopeType = row.scopeType === 'APP_SUBSYSTEM' ? 'APP_SUBSYSTEM' : 'APP_SYSTEM'
  form.scopeId = row.scopeId
  form.status = row.status === 'DISABLED' ? 'DISABLED' : 'ACTIVE'
  form.description = row.description || ''
  if (form.scopeType === 'APP_SUBSYSTEM') {
    const sub = subsystems.value.find((s) => s.id === row.scopeId)
    form.parentSystemId = sub?.appSystemId
  } else {
    form.parentSystemId = undefined
  }
  formDlg.value = true
}

async function submitForm() {
  if (!form.name.trim()) {
    ElMessage.warning('请填写名称')
    return
  }
  if (!form.scopeId) {
    ElMessage.warning(form.scopeType === 'APP_SYSTEM' ? '请选择应用系统' : '请选择系统模块')
    return
  }
  saving.value = true
  try {
    if (editingId.value) {
      await updateBaseline(editingId.value, {
        name: form.name.trim(),
        description: form.description,
        scopeType: form.scopeType,
        scopeId: form.scopeId,
        status: form.status,
      })
      ElMessage.success('已保存')
    } else {
      await createBaseline({
        name: form.name.trim(),
        scopeType: form.scopeType,
        scopeId: form.scopeId,
        description: form.description || undefined,
      })
      ElMessage.success('已创建')
    }
    formDlg.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function onDelete(row: VulnBaseline) {
  await ElMessageBox.confirm(`删除基线「${row.name}」及其成员关系，不可恢复。确认？`, '删除', { type: 'error' })
  try {
    await deleteBaseline(row.id)
    ElMessage.success('已删除')
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openDetail(row: VulnBaseline) {
  detailBaseline.value = row
  detailDlg.value = true
  itemsPage.value = 0
  await loadItems()
}

async function loadItems() {
  if (!detailBaseline.value) return
  itemsLoading.value = true
  try {
    const { data } = await listBaselineItems(detailBaseline.value.id, itemsPage.value, itemsSize)
    items.value = data.content || []
    itemsTotal.value = data.totalElements || 0
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    itemsLoading.value = false
  }
}

async function onRemoveItem(row: VulnBaselineItem) {
  if (!detailBaseline.value) return
  await ElMessageBox.confirm(`移出漏洞「${row.title || row.vulnerabilityId}」？`, '移出基线', { type: 'warning' })
  try {
    await removeBaselineItem(detailBaseline.value.id, row.vulnerabilityId)
    ElMessage.success('已移出')
    loadItems()
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(async () => {
  await loadAssets()
  await load()
})
</script>

<style scoped>
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.drawer-tip {
  margin: 0 0 12px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
  line-height: 1.5;
}
.title-with-help {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.title-with-help h1 {
  margin: 0;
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
.help-pop p {
  margin: 0 0 8px;
  font-size: 13px;
  line-height: 1.55;
  color: var(--el-text-color-regular);
}
.help-pop p:last-child {
  margin-bottom: 0;
}
.help-title {
  font-weight: 600;
  color: var(--el-text-color-primary) !important;
}
.help-note {
  color: var(--el-text-color-secondary) !important;
  font-size: 12px !important;
}
</style>
