<template>
  <div class="page">
    <div class="toolbar">
      <h2 class="page-title" style="margin:0">项目资产</h2>
      <div class="toolbar-actions">
        <el-button v-if="can('asset.projects.import')" @click="openImport">Excel 导入</el-button>
        <el-button v-if="can('asset.projects.create')" type="primary" @click="openCreate">新增</el-button>
      </div>
    </div>
    <el-card shadow="never" class="filter-card">
      <el-form :inline="true" @submit.prevent="applyFilter">
        <el-form-item label="关键词">
          <el-input
            v-model="query.keyword"
            clearable
            placeholder="编码 / 名称"
            style="width: 180px"
            @keyup.enter="applyFilter"
          />
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="query.status" clearable placeholder="全部" style="width: 120px">
            <el-option v-for="o in PROJECT_STATUSES" :key="o" :label="o" :value="o" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="query.category" clearable placeholder="全部" style="width: 110px">
            <el-option v-for="o in PROJECT_TYPES" :key="o" :label="o" :value="o" />
          </el-select>
        </el-form-item>
        <el-form-item label="业主部门">
          <el-tree-select
            v-model="query.ownerDeptId"
            :data="orgTree"
            check-strictly
            filterable
            clearable
            default-expand-all
            :render-after-expand="false"
            :filter-node-method="filterOrgNode"
            placeholder="全部"
            style="width: 160px"
            :props="{ label: 'label', value: 'value', children: 'children' }"
          />
        </el-form-item>
        <el-form-item label="项目周期">
          <el-date-picker
            v-model="query.dateRange"
            type="daterange"
            value-format="YYYY-MM-DD"
            range-separator="至"
            start-placeholder="开始"
            end-placeholder="结束"
            style="width: 260px"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="applyFilter">查询</el-button>
          <el-button @click="resetFilter">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>
    <el-card shadow="never">
      <el-table :data="pagedRows" v-loading="loading" stripe table-layout="fixed">
        <el-table-column type="index" label="序号" width="64" :index="indexOf" />
        <el-table-column prop="code" label="项目编号" width="150" show-overflow-tooltip />
        <el-table-column prop="name" label="项目名称" min-width="160" show-overflow-tooltip />
        <el-table-column prop="category" label="项目类型" width="90" show-overflow-tooltip />
        <el-table-column prop="status" label="项目状态" width="100" show-overflow-tooltip />
        <el-table-column prop="ownerDeptName" label="业主部门" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.ownerDeptName || '—' }}</template>
        </el-table-column>
        <el-table-column label="开始时间" width="120">
          <template #default="{ row }">{{ row.startDate || '—' }}</template>
        </el-table-column>
        <el-table-column label="结束时间" width="120">
          <template #default="{ row }">{{ row.endDate || '—' }}</template>
        </el-table-column>
        <el-table-column
          v-if="can('asset.projects.edit') || can('profile.security')"
          label="操作"
          :width="36 + ((can('asset.projects.edit') ? 1 : 0) + (can('profile.security') ? 1 : 0)) * 28"
          fixed="right"
        >
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp v-if="can('asset.projects.edit')" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
              <RowOp
                v-if="can('profile.security')"
                tip="漏洞画像"
                :icon="DataAnalysis"
                @click="$router.push(`/profiles/security?scopeType=PROJECT&scopeId=${row.id}`)"
              />
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div class="pager">
        <el-pagination
          v-model:current-page="page"
          v-model:page-size="pageSize"
          :total="filteredRows.length"
          :page-sizes="[10, 20, 50, 100]"
          layout="total, sizes, prev, pager, next"
          background
        />
      </div>
    </el-card>

    <el-drawer v-model="visible" :title="editing ? `编辑项目 · ${form.name || form.code}` : '新增项目'" size="640px">
      <el-form label-width="100px" class="asset-form" label-position="top">
        <div class="form-section">
          <div class="form-section-title">基础信息</div>
          <div class="form-grid">
            <el-form-item label="项目编号" required>
              <el-input v-model="form.code" :disabled="!!editing" placeholder="创建后不可修改" />
            </el-form-item>
            <el-form-item label="项目名称" required>
              <el-input v-model="form.name" />
            </el-form-item>
            <el-form-item label="项目类型">
              <el-select v-model="form.category" clearable style="width:100%">
                <el-option v-for="o in PROJECT_TYPES" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="项目状态" required>
              <el-select v-model="form.status" style="width:100%">
                <el-option v-for="o in PROJECT_STATUSES" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="项目阶段">
              <el-select v-model="form.phase" clearable style="width:100%">
                <el-option v-for="o in PROJECT_PHASES" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="建设方式">
              <el-select v-model="form.buildMethod" clearable style="width:100%">
                <el-option v-for="o in BUILD_METHODS" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="开始时间">
              <el-date-picker
                v-model="form.startDate"
                type="date"
                value-format="YYYY-MM-DD"
                placeholder="选择开始日期"
                style="width:100%"
              />
            </el-form-item>
            <el-form-item label="结束时间">
              <el-date-picker
                v-model="form.endDate"
                type="date"
                value-format="YYYY-MM-DD"
                placeholder="选择结束日期"
                style="width:100%"
              />
            </el-form-item>
          </div>
          <el-form-item label="项目说明">
            <el-input v-model="form.description" type="textarea" :rows="3" placeholder="项目背景、范围与目标" />
          </el-form-item>
        </div>

        <div class="form-section">
          <div class="form-section-title">组织与负责人</div>
          <div class="form-grid">
            <el-form-item label="业主部门">
              <el-tree-select
                v-model="form.ownerDeptId"
                :data="orgTree"
                check-strictly
                filterable
                clearable
                default-expand-all
                :render-after-expand="false"
                :filter-node-method="filterOrgNode"
                placeholder="请选择部门"
                style="width:100%"
                :props="{ label: 'label', value: 'value', children: 'children' }"
              />
            </el-form-item>
            <el-form-item label="项目经理">
              <el-select v-model="form.pmUserId" clearable filterable style="width:100%">
                <el-option
                  v-for="u in users"
                  :key="u.id"
                  :label="formatUserLabel(u)"
                  :value="u.id"
                />
              </el-select>
            </el-form-item>
            <el-form-item label="技术经理">
              <el-select v-model="form.techManagerUserId" clearable filterable style="width:100%">
                <el-option
                  v-for="u in users"
                  :key="u.id"
                  :label="formatUserLabel(u)"
                  :value="u.id"
                />
              </el-select>
            </el-form-item>
            <el-form-item label="业务经理">
              <el-select v-model="form.bizManagerUserId" clearable filterable style="width:100%">
                <el-option
                  v-for="u in users"
                  :key="u.id"
                  :label="formatUserLabel(u)"
                  :value="u.id"
                />
              </el-select>
            </el-form-item>
          </div>
        </div>

        <div class="form-section">
          <div class="form-section-title">关联应用</div>
          <p class="form-hint">选择本项目关联的应用系统。</p>
          <el-form-item label="应用系统">
            <el-select
              v-model="form.appSystemIds"
              multiple
              filterable
              clearable
              style="width:100%"
              placeholder="选择关联应用系统"
            >
              <el-option v-for="s in systems" :key="s.id" :label="`${s.name} (${s.code})`" :value="s.id" />
            </el-select>
          </el-form-item>
        </div>

        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存</el-button>
          <el-button @click="visible = false">取消</el-button>
        </el-form-item>
      </el-form>
    </el-drawer>

    <el-dialog v-model="importVisible" title="Excel 导入项目资产" width="520px" destroy-on-close>
      <div class="import-actions">
        <el-button @click="onDownloadTemplate">下载模板与示例</el-button>
        <el-upload :show-file-list="false" :auto-upload="false" accept=".xlsx" :on-change="onImportFile">
          <el-button type="primary" :loading="importing">选择文件并导入</el-button>
        </el-upload>
      </div>
      <div v-if="importResult" class="import-result">
        <p>
          成功 <strong>{{ importResult.success }}</strong>，
          跳过 <strong>{{ importResult.skipped }}</strong>，
          失败 <strong>{{ importResult.failed }}</strong>
        </p>
        <ul v-if="importResult.errors?.length" class="import-errors">
          <li v-for="(e, i) in importResult.errors.slice(0, 20)" :key="i">{{ e }}</li>
          <li v-if="importResult.errors.length > 20">…其余 {{ importResult.errors.length - 20 }} 条略</li>
        </ul>
      </div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, type UploadFile } from 'element-plus'
import { DataAnalysis, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createProject,
  downloadProjectImportTemplate,
  importProjectsExcel,
  listAppSystems,
  listProjects,
  updateProject,
  type AppSystem,
  type ExcelImportResult,
  type ProjectAsset,
} from '@/api/asset'
import { listOrgUnits, listUsers, type OrgUnit, type SysUser } from '@/api/system'
import { usePermission } from '@/composables/usePermission'
import { deptInSubtree, filterOrgNode, orgTree as buildOrgTree } from '@/utils/org'
import { formatUserLabel } from '@/utils/user'

const PROJECT_TYPES = ['甲类', '乙类']
const PROJECT_STATUSES = ['进行中', '已结束', '已关闭', '已暂停', '已取消']
const PROJECT_PHASES = ['立项', '建设', '测试', '上线', '运维', '收尾']
const BUILD_METHODS = ['自建', '外采', '合作建设']

const { can } = usePermission()
const allRows = ref<ProjectAsset[]>([])
const query = reactive({
  keyword: '',
  status: '',
  category: '',
  ownerDeptId: undefined as number | undefined,
  dateRange: null as [string, string] | null,
})
const applied = reactive({
  keyword: '',
  status: '',
  category: '',
  ownerDeptId: undefined as number | undefined,
  dateRange: null as [string, string] | null,
})
const page = ref(1)
const pageSize = ref(20)
const filteredRows = computed(() => {
  const kw = applied.keyword.trim().toLowerCase()
  const [rangeStart, rangeEnd] = applied.dateRange || []
  return allRows.value.filter((r) => {
    if (applied.status && r.status !== applied.status) return false
    if (applied.category && r.category !== applied.category) return false
    if (!deptInSubtree(orgs.value, applied.ownerDeptId, r.ownerDeptId)) return false
    if (kw && !(`${r.code || ''} ${r.name || ''}`.toLowerCase().includes(kw))) return false
    // Overlap: project period intersects selected range（无起止日期的项目在按时间筛选时排除）
    if (rangeStart || rangeEnd) {
      if (!r.startDate && !r.endDate) return false
      const qs = rangeStart || '0000-01-01'
      const qe = rangeEnd || '9999-12-31'
      const ps = r.startDate || '0000-01-01'
      const pe = r.endDate || '9999-12-31'
      if (pe < qs || ps > qe) return false
    }
    return true
  })
})
const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredRows.value.slice(start, start + pageSize.value)
})
function applyFilter() {
  Object.assign(applied, {
    keyword: query.keyword,
    status: query.status,
    category: query.category,
    ownerDeptId: query.ownerDeptId,
    dateRange: query.dateRange ? [...query.dateRange] as [string, string] : null,
  })
  page.value = 1
}
function resetFilter() {
  query.keyword = ''
  query.status = ''
  query.category = ''
  query.ownerDeptId = undefined
  query.dateRange = null
  applyFilter()
}
function indexOf(i: number) {
  return (page.value - 1) * pageSize.value + i + 1
}
const systems = ref<AppSystem[]>([])
const orgs = ref<OrgUnit[]>([])
const orgTree = computed(() => buildOrgTree(orgs.value))
const users = ref<SysUser[]>([])
const loading = ref(false)
const visible = ref(false)
const saving = ref(false)
const editing = ref<ProjectAsset | null>(null)
const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)

const emptyForm = () => ({
  code: '',
  name: '',
  category: '甲类' as string | null,
  status: '进行中',
  phase: null as string | null,
  buildMethod: null as string | null,
  startDate: null as string | null,
  endDate: null as string | null,
  description: '',
  ownerDeptId: undefined as number | undefined,
  pmUserId: undefined as number | undefined,
  techManagerUserId: undefined as number | undefined,
  bizManagerUserId: undefined as number | undefined,
  appSystemIds: [] as number[],
})

const form = reactive(emptyForm())

async function load() {
  loading.value = true
  try {
    const [p, s, o, u] = await Promise.all([listProjects(), listAppSystems(), listOrgUnits(), listUsers()])
    allRows.value = p.data
    systems.value = s.data
    orgs.value = o.data
    users.value = u.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, emptyForm())
  visible.value = true
}

function openEdit(row: ProjectAsset) {
  editing.value = row
  Object.assign(form, {
    code: row.code,
    name: row.name,
    category: row.category || null,
    status: row.status || '进行中',
    phase: row.phase || null,
    buildMethod: row.buildMethod || null,
    startDate: row.startDate || null,
    endDate: row.endDate || null,
    description: row.description || '',
    ownerDeptId: row.ownerDeptId ?? undefined,
    pmUserId: row.pmUserId ?? undefined,
    techManagerUserId: row.techManagerUserId ?? undefined,
    bizManagerUserId: row.bizManagerUserId ?? undefined,
    appSystemIds: [...(row.appSystemIds || [])],
  })
  visible.value = true
}

async function save() {
  if (!form.code?.trim() || !form.name?.trim()) {
    ElMessage.warning('请填写项目编号与名称')
    return
  }
  if (!form.status) {
    ElMessage.warning('请选择项目状态')
    return
  }
  if (form.startDate && form.endDate && form.endDate < form.startDate) {
    ElMessage.warning('结束时间不能早于开始时间')
    return
  }
  saving.value = true
  try {
    const body = {
      code: form.code.trim(),
      name: form.name.trim(),
      category: form.category,
      status: form.status,
      phase: form.phase,
      buildMethod: form.buildMethod,
      startDate: form.startDate || null,
      endDate: form.endDate || null,
      description: form.description || null,
      ownerDeptId: form.ownerDeptId ?? null,
      pmUserId: form.pmUserId ?? null,
      techManagerUserId: form.techManagerUserId ?? null,
      bizManagerUserId: form.bizManagerUserId ?? null,
      appSystemIds: form.appSystemIds,
    }
    if (editing.value) {
      await updateProject(editing.value.id, body)
    } else {
      await createProject(body)
    }
    ElMessage.success('已保存')
    visible.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(load)

function openImport() {
  importResult.value = null
  importVisible.value = true
}

async function onDownloadTemplate() {
  try {
    await downloadProjectImportTemplate()
    ElMessage.success('模板已下载')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function onImportFile(file: UploadFile) {
  const raw = file.raw
  if (!raw) return
  importing.value = true
  importResult.value = null
  try {
    const { data } = await importProjectsExcel(raw)
    importResult.value = data
    if (data.success > 0) {
      ElMessage.success(`成功导入 ${data.success} 条`)
      load()
    } else if (data.failed === 0 && data.skipped > 0) {
      ElMessage.info(`全部跳过（已存在）${data.skipped} 条`)
    } else {
      ElMessage.warning('导入完成，请查看失败明细')
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importing.value = false
  }
}
</script>

<style scoped>
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}
.toolbar-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}
.filter-card {
  margin-bottom: 12px;
}
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 14px;
}
.import-actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: center;
}
.import-result {
  margin-top: 14px;
  font-size: 13px;
  color: #374151;
}
.import-errors {
  margin: 8px 0 0;
  padding-left: 18px;
  color: #b42318;
  max-height: 180px;
  overflow: auto;
}
.form-section {
  margin-bottom: 20px;
  padding-bottom: 8px;
  border-bottom: 1px solid #eef2f7;
}
.form-section:last-of-type {
  border-bottom: none;
}
.form-section-title {
  font-weight: 600;
  font-size: 14px;
  color: #111827;
  margin-bottom: 12px;
}
.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 16px;
}
.form-grid .span-2 {
  grid-column: 1 / -1;
}
.form-hint {
  margin: 0 0 10px;
  font-size: 12px;
  color: #6b7280;
  line-height: 1.5;
}
</style>
