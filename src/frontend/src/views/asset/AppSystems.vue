<template>
  <div class="page">
    <div class="toolbar">
      <h2 class="page-title" style="margin:0">应用系统</h2>
      <div class="toolbar-actions">
        <el-button v-if="can('asset.app-systems.import')" @click="openImport">Excel 导入</el-button>
        <el-button v-if="can('asset.app-systems.create')" type="primary" @click="openCreate">新增应用系统</el-button>
      </div>
    </div>
    <el-card shadow="never" class="filter-card">
      <el-form :inline="true" @submit.prevent="applyFilter">
        <el-form-item label="关键词">
          <el-input
            v-model="query.keyword"
            clearable
            placeholder="编码 / 名称"
            style="width: 200px"
            @keyup.enter="applyFilter"
          />
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="query.status" clearable placeholder="全部" style="width: 140px">
            <el-option v-for="o in SYSTEM_STATUSES" :key="o" :label="o" :value="o" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统类型">
          <el-select v-model="query.systemType" clearable placeholder="全部" style="width: 140px">
            <el-option v-for="o in SYSTEM_TYPES" :key="o" :label="o" :value="o" />
          </el-select>
        </el-form-item>
        <el-form-item label="业务部门">
          <el-tree-select
            v-model="query.bizDeptId"
            :data="orgTree"
            check-strictly
            filterable
            clearable
            default-expand-all
            :render-after-expand="false"
            :filter-node-method="filterOrgNode"
            placeholder="全部"
            style="width: 180px"
            :props="{ label: 'label', value: 'value', children: 'children' }"
          />
        </el-form-item>
        <el-form-item label="开发部门">
          <el-tree-select
            v-model="query.devDeptId"
            :data="orgTree"
            check-strictly
            filterable
            clearable
            default-expand-all
            :render-after-expand="false"
            :filter-node-method="filterOrgNode"
            placeholder="全部"
            style="width: 180px"
            :props="{ label: 'label', value: 'value', children: 'children' }"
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
        <el-table-column prop="code" label="编码" width="140" show-overflow-tooltip />
        <el-table-column prop="name" label="系统名称" min-width="160" show-overflow-tooltip />
        <el-table-column label="版本" width="110" show-overflow-tooltip>
          <template #default="{ row }">
            <AssetVersionPopover :latest-version="row.latestVersion" :versions="row.versions" />
          </template>
        </el-table-column>
        <el-table-column prop="bizDeptName" label="业务部门" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.bizDeptName || row.deptName || '—' }}</template>
        </el-table-column>
        <el-table-column prop="devDeptName" label="开发部门" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.devDeptName || '—' }}</template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="100" show-overflow-tooltip />
        <el-table-column prop="subsystemCount" label="系统模块数" width="100" />
        <el-table-column prop="ownerName" label="负责人" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">{{ row.ownerName || '—' }}</template>
        </el-table-column>
        <el-table-column
          label="操作"
          :width="36 + (3 + (can('asset.app-systems.edit') ? 1 : 0) + (can('profile.security') ? 1 : 0)) * 28"
          fixed="right"
        >
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp v-if="can('asset.app-systems.edit')" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
              <RowOp tip="版本" :icon="PriceTag" @click="openVersions(row)" />
              <RowOp
                :tip="canMaintainSystem(row) ? '仓库' : '没有维护权限'"
                :icon="FolderOpened"
                :disabled="!canMaintainSystem(row)"
                @click="openRepos(row)"
              />
              <RowOp
                v-if="can('profile.security')"
                tip="漏洞画像"
                :icon="DataAnalysis"
                @click="$router.push(`/profiles/security?scopeType=APP_SYSTEM&scopeId=${row.id}`)"
              />
              <RowOp tip="系统模块" :icon="Grid" @click="$router.push('/assets/app-subsystems')" />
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

    <el-drawer
      v-model="visible"
      :title="editing ? `编辑应用系统 · ${form.name || form.code}` : '新增应用系统'"
      size="640px"
    >
      <el-form label-position="top" class="asset-form">
        <div class="form-section">
          <div class="form-section-title">基础信息</div>
          <div class="form-grid">
            <el-form-item label="系统编码" required>
              <el-input v-model="form.code" :disabled="!!editing" placeholder="创建后不可修改" />
            </el-form-item>
            <el-form-item label="系统名称" required>
              <el-input v-model="form.name" />
            </el-form-item>
            <el-form-item label="系统类型">
              <el-select v-model="form.systemType" clearable style="width:100%">
                <el-option v-for="o in SYSTEM_TYPES" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="form.status" style="width:100%">
                <el-option v-for="o in SYSTEM_STATUSES" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
          </div>
          <el-form-item label="系统描述">
            <el-input v-model="form.description" type="textarea" :rows="2" placeholder="系统用途、业务范围等" />
          </el-form-item>
        </div>

        <div class="form-section">
          <div class="form-section-title">组织与负责人</div>
          <div class="form-grid">
            <el-form-item label="业务部门">
              <el-tree-select
                v-model="form.bizDeptId"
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
            <el-form-item label="开发部门">
              <el-tree-select
                v-model="form.devDeptId"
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
            <el-form-item label="负责人">
              <el-select v-model="form.ownerUserId" clearable filterable style="width:100%">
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
          <div class="form-section-title">安全属性</div>
          <div class="form-grid">
            <el-form-item label="等保级别">
              <el-select v-model="form.certLevel" clearable style="width:100%">
                <el-option v-for="o in CERT_LEVELS" :key="o" :label="o" :value="o" />
              </el-select>
            </el-form-item>
            <el-form-item label="互联网暴露">
              <el-select v-model="form.internetFacing" clearable style="width:100%">
                <el-option label="是" :value="true" />
                <el-option label="否" :value="false" />
              </el-select>
            </el-form-item>
          </div>
        </div>

        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存</el-button>
          <el-button @click="visible = false">取消</el-button>
        </el-form-item>
      </el-form>
    </el-drawer>

    <el-dialog v-model="importVisible" title="Excel 导入应用系统" width="520px" destroy-on-close>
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

    <AssetVersionManager
      v-model="versionVisible"
      kind="system"
      :asset-id="versionAssetId"
      :asset-name="versionAssetName"
      :readonly="!versionCanMaintain"
      @changed="load"
    />
    <AssetRepoManager
      v-model="repoVisible"
      kind="system"
      :asset-id="repoAssetId"
      :asset-name="repoAssetName"
    />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, type UploadFile } from 'element-plus'
import { DataAnalysis, EditPen, FolderOpened, Grid, PriceTag } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createAppSystem,
  downloadAppSystemImportTemplate,
  importAppSystemsExcel,
  listAppSystems,
  updateAppSystem,
  type AppSystem,
  type ExcelImportResult,
} from '@/api/asset'
import { listOrgUnits, listUsers, type OrgUnit, type SysUser } from '@/api/system'
import AssetRepoManager from '@/components/asset/AssetRepoManager.vue'
import AssetVersionManager from '@/components/asset/AssetVersionManager.vue'
import AssetVersionPopover from '@/components/asset/AssetVersionPopover.vue'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'
import { deptInSubtree, filterOrgNode, orgTree as buildOrgTree } from '@/utils/org'
import { formatUserLabel } from '@/utils/user'

const SYSTEM_TYPES = ['渠道应用', '核心系统', '支撑平台']
const SYSTEM_STATUSES = ['活跃', '下线', '规划中']
const CERT_LEVELS = ['一级', '二级', '三级', '四级']

const { can } = usePermission()
const user = useUserStore()
const allRows = ref<AppSystem[]>([])
const query = reactive({
  keyword: '',
  status: '',
  systemType: '',
  bizDeptId: undefined as number | undefined,
  devDeptId: undefined as number | undefined,
})
const applied = reactive({
  keyword: '',
  status: '',
  systemType: '',
  bizDeptId: undefined as number | undefined,
  devDeptId: undefined as number | undefined,
})
const page = ref(1)
const pageSize = ref(20)
const orgTree = computed(() => buildOrgTree(orgs.value))
const filteredRows = computed(() => {
  const kw = applied.keyword.trim().toLowerCase()
  return allRows.value.filter((r) => {
    if (applied.status && r.status !== applied.status) return false
    if (applied.systemType && r.systemType !== applied.systemType) return false
    const bizId = r.bizDeptId ?? r.deptId
    if (!deptInSubtree(orgs.value, applied.bizDeptId, bizId)) return false
    if (!deptInSubtree(orgs.value, applied.devDeptId, r.devDeptId)) return false
    if (kw && !(`${r.code || ''} ${r.name || ''}`.toLowerCase().includes(kw))) return false
    return true
  })
})
const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredRows.value.slice(start, start + pageSize.value)
})
function applyFilter() {
  Object.assign(applied, { ...query })
  page.value = 1
}
function resetFilter() {
  query.keyword = ''
  query.status = ''
  query.systemType = ''
  query.bizDeptId = undefined
  query.devDeptId = undefined
  applyFilter()
}
const orgs = ref<OrgUnit[]>([])
const users = ref<SysUser[]>([])
const loading = ref(false)
const visible = ref(false)
const saving = ref(false)
const editing = ref<AppSystem | null>(null)
const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)
const versionVisible = ref(false)
const versionAssetId = ref(0)
const versionAssetName = ref('')
const versionCanMaintain = ref(false)
const repoVisible = ref(false)
const repoAssetId = ref(0)
const repoAssetName = ref('')

function canMaintainSystem(row: AppSystem) {
  const uid = user.currentUser?.id
  return user.roles.includes('PLATFORM_ADMIN') || (uid != null && row.ownerUserId === uid)
}

const emptyForm = () => ({
  code: '',
  name: '',
  status: '活跃',
  systemType: null as string | null,
  description: '',
  bizDeptId: undefined as number | undefined,
  devDeptId: undefined as number | undefined,
  ownerUserId: undefined as number | undefined,
  certLevel: null as string | null,
  internetFacing: undefined as boolean | undefined,
})

const form = reactive(emptyForm())

async function load() {
  loading.value = true
  try {
    const [s, o, u] = await Promise.all([listAppSystems(), listOrgUnits(), listUsers()])
    allRows.value = s.data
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

function openEdit(row: AppSystem) {
  editing.value = row
  Object.assign(form, {
    code: row.code,
    name: row.name,
    status: row.status || '活跃',
    systemType: row.systemType || null,
    description: row.description || '',
    bizDeptId: row.bizDeptId ?? row.deptId ?? undefined,
    devDeptId: row.devDeptId ?? undefined,
    ownerUserId: row.ownerUserId ?? undefined,
    certLevel: row.certLevel || null,
    internetFacing: row.internetFacing ?? undefined,
  })
  visible.value = true
}

function openVersions(row: AppSystem) {
  versionAssetId.value = row.id
  versionAssetName.value = row.name || row.code
  versionCanMaintain.value = canMaintainSystem(row)
  versionVisible.value = true
}

function openRepos(row: AppSystem) {
  repoAssetId.value = row.id
  repoAssetName.value = row.name || row.code
  repoVisible.value = true
}

async function save() {
  if (!form.code?.trim() || !form.name?.trim()) {
    ElMessage.warning('请填写系统编码与名称')
    return
  }
  saving.value = true
  try {
    const body = {
      code: form.code.trim(),
      name: form.name.trim(),
      status: form.status,
      systemType: form.systemType,
      description: form.description || null,
      bizDeptId: form.bizDeptId ?? null,
      devDeptId: form.devDeptId ?? null,
      deptId: form.bizDeptId ?? null,
      ownerUserId: form.ownerUserId ?? null,
      certLevel: form.certLevel,
      internetFacing: form.internetFacing ?? null,
    }
    if (editing.value) await updateAppSystem(editing.value.id, body)
    else await createAppSystem(body)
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
    await downloadAppSystemImportTemplate()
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
    const { data } = await importAppSystemsExcel(raw)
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
  margin-bottom: 8px;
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
.form-section-title {
  font-weight: 600;
  font-size: 14px;
  margin-bottom: 12px;
}
.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 16px;
}
</style>
