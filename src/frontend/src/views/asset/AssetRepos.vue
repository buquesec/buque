<template>
  <div class="page">
    <div class="toolbar">
      <h2 class="page-title" style="margin:0">仓库地址管理</h2>
      <div class="toolbar-actions">
        <el-button v-if="can('asset.repos.import')" @click="openImport">Excel 导入</el-button>
      </div>
    </div>
    <el-card shadow="never" class="filter-card">
      <el-form :inline="true" @submit.prevent="load">
        <el-form-item label="关键词">
          <el-input
            v-model="query.keyword"
            clearable
            placeholder="系统 / 编码 / 地址 / 分支 / 账号"
            style="width: 260px"
            @keyup.enter="load"
          />
        </el-form-item>
        <el-form-item label="归属">
          <el-select v-model="query.scopeType" clearable placeholder="全部" style="width: 140px">
            <el-option label="应用系统" value="APP_SYSTEM" />
            <el-option label="系统模块" value="APP_SUBSYSTEM" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="query.repoType" clearable placeholder="全部" style="width: 120px">
            <el-option label="Git" value="GIT" />
            <el-option label="SVN" value="SVN" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="load">查询</el-button>
          <el-button @click="reset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>
    <el-card shadow="never">
      <p class="hint">仅平台管理员可查询、编辑和导入全部仓库。列表不显示密码，编辑时留空则不修改原密码。</p>
      <el-table :data="pagedRows" v-loading="loading" stripe border size="small">
        <el-table-column label="归属" width="100">
          <template #default="{ row }">{{ row.scopeType === 'APP_SUBSYSTEM' ? '系统模块' : '应用系统' }}</template>
        </el-table-column>
        <el-table-column prop="appSystemName" label="应用系统" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.appSystemName || '—' }}</template>
        </el-table-column>
        <el-table-column label="名称" min-width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ row.scopeName || '—' }}</template>
        </el-table-column>
        <el-table-column prop="scopeCode" label="编码" min-width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ row.scopeCode || '—' }}</template>
        </el-table-column>
        <el-table-column label="类型" width="72">
          <template #default="{ row }">{{ row.repoType === 'SVN' ? 'SVN' : 'Git' }}</template>
        </el-table-column>
        <el-table-column prop="repoUrl" label="地址" min-width="220" show-overflow-tooltip />
        <el-table-column prop="branch" label="分支" width="110" show-overflow-tooltip>
          <template #default="{ row }">{{ row.branch || '—' }}</template>
        </el-table-column>
        <el-table-column prop="username" label="账号" width="110" show-overflow-tooltip>
          <template #default="{ row }">{{ row.username || '—' }}</template>
        </el-table-column>
        <el-table-column label="密码" width="88" align="center">
          <template #default="{ row }">
            <el-tag v-if="row.passwordSet" size="small" type="success">已设置</el-tag>
            <span v-else>未设置</span>
          </template>
        </el-table-column>
        <el-table-column prop="remark" label="备注" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.remark || '—' }}</template>
        </el-table-column>
        <el-table-column label="更新时间" width="168" show-overflow-tooltip>
          <template #default="{ row }">{{ formatDateTime(row.updatedAt) }}</template>
        </el-table-column>
        <el-table-column v-if="canEdit" label="操作" width="92" fixed="right">
          <template #default="{ row }">
            <div class="row-ops">
              <RowOp tip="编辑" :icon="EditPen" @click="openEdit(row)" />
              <RowOp tip="删除" :icon="Delete" type="danger" @click="remove(row)" />
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div class="pager">
        <el-pagination
          v-model:current-page="page"
          v-model:page-size="pageSize"
          :total="rows.length"
          :page-sizes="[10, 20, 50, 100]"
          layout="total, sizes, prev, pager, next"
          background
        />
      </div>
    </el-card>

    <el-dialog v-model="formVisible" title="编辑仓库" width="520px" append-to-body destroy-on-close>
      <el-form label-width="90px">
        <el-form-item label="归属">
          <el-input :model-value="editingLabel" disabled />
        </el-form-item>
        <el-form-item label="类型" required>
          <el-select v-model="form.repoType" style="width: 100%">
            <el-option label="Git" value="GIT" />
            <el-option label="SVN" value="SVN" />
          </el-select>
        </el-form-item>
        <el-form-item label="仓库地址" required>
          <el-input v-model="form.repoUrl" maxlength="1024" />
        </el-form-item>
        <el-form-item label="分支">
          <el-input v-model="form.branch" maxlength="256" placeholder="Git 分支，或 SVN 路径，可空" />
        </el-form-item>
        <el-form-item label="用户名">
          <el-input v-model="form.username" maxlength="256" autocomplete="off" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input
            v-model="form.password"
            type="password"
            show-password
            maxlength="512"
            autocomplete="new-password"
            :placeholder="editing?.passwordSet ? '已设置，留空则不修改' : '可选'"
          />
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="form.remark" maxlength="512" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="formVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="importVisible" title="Excel 导入仓库地址" width="520px" destroy-on-close>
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
import { ElMessage, ElMessageBox, type UploadFile } from 'element-plus'
import { Delete, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  deleteAppSubsystemRepo,
  deleteAppSystemRepo,
  downloadAssetRepoImportTemplate,
  importAssetReposExcel,
  listAssetRepos,
  updateAppSubsystemRepo,
  updateAppSystemRepo,
  type AssetRepoAdminRow,
  type ExcelImportResult,
} from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'
import { formatDateTime } from '@/utils/datetime'

const { can } = usePermission()
const user = useUserStore()
const canEdit = computed(() => user.roles.includes('PLATFORM_ADMIN') || can('asset.repos.edit'))
const rows = ref<AssetRepoAdminRow[]>([])
const loading = ref(false)
const page = ref(1)
const pageSize = ref(10)
const query = reactive({ keyword: '', scopeType: '', repoType: '' })
const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)
const formVisible = ref(false)
const saving = ref(false)
const editing = ref<AssetRepoAdminRow | null>(null)
const form = reactive({
  repoType: 'GIT',
  repoUrl: '',
  branch: '',
  username: '',
  password: '',
  remark: '',
})

const editingLabel = computed(() => {
  const row = editing.value
  if (!row) return ''
  const kind = row.scopeType === 'APP_SUBSYSTEM' ? '系统模块' : '应用系统'
  return `${kind} · ${row.scopeName || row.scopeCode || ''}`
})

const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return rows.value.slice(start, start + pageSize.value)
})

async function load() {
  loading.value = true
  try {
    const { data } = await listAssetRepos({
      keyword: query.keyword.trim() || undefined,
      scopeType: query.scopeType || undefined,
      repoType: query.repoType || undefined,
    })
    rows.value = data
    page.value = 1
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function reset() {
  query.keyword = ''
  query.scopeType = ''
  query.repoType = ''
  load()
}

function openEdit(row: AssetRepoAdminRow) {
  editing.value = row
  form.repoType = row.repoType || 'GIT'
  form.repoUrl = row.repoUrl || ''
  form.branch = row.branch || ''
  form.username = row.username || ''
  form.password = ''
  form.remark = row.remark || ''
  formVisible.value = true
}

async function save() {
  const row = editing.value
  if (!row) return
  if (!form.repoUrl.trim()) {
    ElMessage.warning('请填写仓库地址')
    return
  }
  saving.value = true
  try {
    const body = {
      repoType: form.repoType,
      repoUrl: form.repoUrl.trim(),
      branch: form.branch.trim() || null,
      username: form.username.trim() || null,
      password: form.password,
      remark: form.remark.trim() || null,
    }
    if (row.scopeType === 'APP_SUBSYSTEM') await updateAppSubsystemRepo(row.scopeId, row.id, body)
    else await updateAppSystemRepo(row.scopeId, row.id, body)
    ElMessage.success('已保存')
    formVisible.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function remove(row: AssetRepoAdminRow) {
  await ElMessageBox.confirm(`删除仓库「${row.repoUrl}」？`, '确认删除', { type: 'warning' })
  try {
    if (row.scopeType === 'APP_SUBSYSTEM') await deleteAppSubsystemRepo(row.scopeId, row.id)
    else await deleteAppSystemRepo(row.scopeId, row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function openImport() {
  importResult.value = null
  importVisible.value = true
}

async function onDownloadTemplate() {
  try {
    await downloadAssetRepoImportTemplate()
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
    const { data } = await importAssetReposExcel(raw)
    importResult.value = data
    if (data.success > 0) {
      ElMessage.success(`成功导入 ${data.success} 条`)
      load()
    } else {
      ElMessage.warning('导入完成，请查看失败明细')
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importing.value = false
  }
}

onMounted(load)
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
.hint {
  margin: 0 0 12px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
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
}
.import-errors {
  margin: 8px 0 0;
  padding-left: 18px;
  max-height: 180px;
  overflow: auto;
}
</style>
