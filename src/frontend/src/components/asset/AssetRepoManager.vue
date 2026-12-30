<template>
  <el-drawer
    :model-value="modelValue"
    :title="`仓库地址 · ${assetName || ''}`"
    size="860px"
    destroy-on-close
    @update:model-value="emit('update:modelValue', $event)"
  >
    <p class="hint">
      {{
        kind === 'system'
          ? '仅该应用系统负责人与平台管理员可见，其他人看不到这些地址和分支。'
          : '仅该系统模块负责人、所属系统负责人与平台管理员可见，其他人看不到这些地址和分支。'
      }}
    </p>
    <div class="ver-toolbar">
      <el-button type="primary" @click="openCreate">新增仓库</el-button>
      <el-button @click="reload" :loading="loading">刷新</el-button>
    </div>
    <el-table :data="rows" v-loading="loading" stripe border size="small" table-layout="fixed" class="ver-table">
      <el-table-column label="类型" width="72">
        <template #default="{ row }">{{ row.repoType === 'SVN' ? 'SVN' : 'Git' }}</template>
      </el-table-column>
      <el-table-column prop="repoUrl" label="地址" min-width="220" show-overflow-tooltip />
      <el-table-column prop="branch" label="分支" width="120" show-overflow-tooltip>
        <template #default="{ row }">{{ row.branch || '—' }}</template>
      </el-table-column>
      <el-table-column prop="username" label="账号" width="120" show-overflow-tooltip>
        <template #default="{ row }">{{ row.username || '—' }}</template>
      </el-table-column>
      <el-table-column label="密码" width="88" align="center">
        <template #default="{ row }">
          <el-tag v-if="row.passwordSet" size="small" type="success">已设置</el-tag>
          <span v-else>未设置</span>
        </template>
      </el-table-column>
      <el-table-column prop="remark" label="备注" min-width="100" show-overflow-tooltip>
        <template #default="{ row }">{{ row.remark || '—' }}</template>
      </el-table-column>
      <el-table-column label="操作" width="92" fixed="right">
        <template #default="{ row }">
          <div class="row-ops">
            <RowOp tip="编辑" :icon="EditPen" @click="openEdit(row)" />
            <RowOp tip="删除" :icon="Delete" type="danger" @click="remove(row)" />
          </div>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="formVisible" :title="editing ? '编辑仓库' : '新增仓库'" width="520px" append-to-body>
      <el-form label-width="90px">
        <el-form-item label="类型" required>
          <el-select v-model="form.repoType" style="width: 100%">
            <el-option label="Git" value="GIT" />
            <el-option label="SVN" value="SVN" />
          </el-select>
        </el-form-item>
        <el-form-item label="仓库地址" required>
          <el-input v-model="form.repoUrl" maxlength="1024" placeholder="https://git.example.com/group/repo.git" />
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
  </el-drawer>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createAppSubsystemRepo,
  createAppSystemRepo,
  deleteAppSubsystemRepo,
  deleteAppSystemRepo,
  listAppSubsystemRepos,
  listAppSystemRepos,
  updateAppSubsystemRepo,
  updateAppSystemRepo,
  type AssetRepo,
} from '@/api/asset'

const props = defineProps<{
  modelValue: boolean
  kind: 'system' | 'subsystem'
  assetId: number
  assetName?: string
}>()

const emit = defineEmits<{
  'update:modelValue': [boolean]
}>()

const rows = ref<AssetRepo[]>([])
const loading = ref(false)
const saving = ref(false)
const formVisible = ref(false)
const editing = ref<AssetRepo | null>(null)
const form = ref({
  repoType: 'GIT',
  repoUrl: '',
  branch: '',
  username: '',
  password: '',
  remark: '',
})

watch(
  () => [props.modelValue, props.assetId, props.kind] as const,
  ([open]) => {
    if (open && props.assetId) reload()
  },
)

async function reload() {
  loading.value = true
  try {
    const { data } =
      props.kind === 'system'
        ? await listAppSystemRepos(props.assetId)
        : await listAppSubsystemRepos(props.assetId)
    rows.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  form.value = { repoType: 'GIT', repoUrl: '', branch: '', username: '', password: '', remark: '' }
  formVisible.value = true
}

function openEdit(row: AssetRepo) {
  editing.value = row
  form.value = {
    repoType: row.repoType || 'GIT',
    repoUrl: row.repoUrl || '',
    branch: row.branch || '',
    username: row.username || '',
    password: '',
    remark: row.remark || '',
  }
  formVisible.value = true
}

async function save() {
  if (!form.value.repoUrl.trim()) {
    ElMessage.warning('请填写仓库地址')
    return
  }
  saving.value = true
  try {
    const body = {
      repoType: form.value.repoType,
      repoUrl: form.value.repoUrl.trim(),
      branch: form.value.branch.trim() || null,
      username: form.value.username.trim() || null,
      password: form.value.password,
      remark: form.value.remark.trim() || null,
    }
    if (editing.value) {
      if (props.kind === 'system') await updateAppSystemRepo(props.assetId, editing.value.id, body)
      else await updateAppSubsystemRepo(props.assetId, editing.value.id, body)
    } else if (props.kind === 'system') {
      await createAppSystemRepo(props.assetId, body)
    } else {
      await createAppSubsystemRepo(props.assetId, body)
    }
    ElMessage.success('已保存')
    formVisible.value = false
    await reload()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function remove(row: AssetRepo) {
  await ElMessageBox.confirm(`删除仓库「${row.repoUrl}」？`, '确认删除', { type: 'warning' })
  try {
    if (props.kind === 'system') await deleteAppSystemRepo(props.assetId, row.id)
    else await deleteAppSubsystemRepo(props.assetId, row.id)
    ElMessage.success('已删除')
    await reload()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}
</script>

<style scoped>
.hint {
  margin: 0 0 12px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
  line-height: 1.5;
}
.ver-toolbar {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}
.ver-table :deep(.el-table__cell) {
  overflow: hidden;
}
.ver-table :deep(.cell) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
