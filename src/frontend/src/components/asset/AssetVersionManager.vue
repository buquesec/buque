<template>
  <el-drawer
    :model-value="modelValue"
    :title="readonly ? `版本查看 · ${assetName || ''}` : `版本维护 · ${assetName || ''}`"
    size="760px"
    destroy-on-close
    @update:model-value="emit('update:modelValue', $event)"
  >
    <div class="ver-toolbar">
      <el-button v-if="!readonly" type="primary" @click="openCreate">新增版本</el-button>
      <el-button @click="reload" :loading="loading">刷新</el-button>
    </div>
    <el-table :data="rows" v-loading="loading" stripe border size="small" table-layout="fixed" class="ver-table">
      <el-table-column prop="version" label="版本号" width="100" show-overflow-tooltip />
      <el-table-column label="最新" width="70" align="center">
        <template #default="{ row }">
          <el-tag v-if="row.latest" size="small" type="success">是</el-tag>
          <span v-else>—</span>
        </template>
      </el-table-column>
      <el-table-column prop="remark" label="备注" min-width="120" show-overflow-tooltip />
      <el-table-column label="发布日期" width="168" show-overflow-tooltip>
        <template #default="{ row }">{{ formatDateTime(row.releasedAt) }}</template>
      </el-table-column>
      <el-table-column v-if="!readonly" label="操作" width="120" fixed="right">
        <template #default="{ row }">
          <div class="row-ops">
            <RowOp tip="编辑" :icon="EditPen" @click="openEdit(row)" />
            <RowOp
              :tip="row.latest ? '已是最新' : '设为最新'"
              :icon="Star"
              :disabled="!!row.latest"
              @click="setLatest(row)"
            />
            <RowOp tip="删除" :icon="Delete" type="danger" @click="remove(row)" />
          </div>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="formVisible" :title="editing ? '编辑版本' : '新增版本'" width="460px" append-to-body>
      <el-form label-width="90px">
        <el-form-item label="版本号" required>
          <el-input v-model="form.version" maxlength="64" placeholder="如 1.0.0" />
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="form.remark" maxlength="512" />
        </el-form-item>
        <el-form-item label="发布日期">
          <el-date-picker
            v-model="form.releasedAt"
            type="date"
            value-format="YYYY-MM-DD"
            placeholder="可选"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item v-if="!editing" label="设为最新">
          <el-switch v-model="form.setLatest" />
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
import { Delete, EditPen, Star } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createAppSubsystemVersion,
  createAppSystemVersion,
  deleteAppSubsystemVersion,
  deleteAppSystemVersion,
  listAppSubsystemVersions,
  listAppSystemVersions,
  setAppSubsystemVersionLatest,
  setAppSystemVersionLatest,
  updateAppSubsystemVersion,
  updateAppSystemVersion,
  type AssetVersion,
} from '@/api/asset'
import { formatDateTime } from '@/utils/datetime'

const props = defineProps<{
  modelValue: boolean
  kind: 'system' | 'subsystem'
  assetId: number
  assetName?: string
  readonly?: boolean
}>()

const emit = defineEmits<{
  'update:modelValue': [boolean]
  changed: []
}>()

const rows = ref<AssetVersion[]>([])
const loading = ref(false)
const saving = ref(false)
const formVisible = ref(false)
const editing = ref<AssetVersion | null>(null)
const form = ref({
  version: '',
  remark: '',
  releasedAt: '' as string | undefined,
  setLatest: true,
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
        ? await listAppSystemVersions(props.assetId)
        : await listAppSubsystemVersions(props.assetId)
    rows.value = data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  if (props.readonly) return
  editing.value = null
  form.value = { version: '', remark: '', releasedAt: undefined, setLatest: true }
  formVisible.value = true
}

function openEdit(row: AssetVersion) {
  if (props.readonly) return
  editing.value = row
  form.value = {
    version: row.version,
    remark: row.remark || '',
    releasedAt: row.releasedAt ? String(row.releasedAt).slice(0, 10) : undefined,
    setLatest: !!row.latest,
  }
  formVisible.value = true
}

async function save() {
  if (props.readonly) return
  if (!form.value.version.trim()) {
    ElMessage.warning('请填写版本号')
    return
  }
  saving.value = true
  try {
    const body = {
      version: form.value.version.trim(),
      remark: form.value.remark || undefined,
      releasedAt: form.value.releasedAt || undefined,
      setLatest: form.value.setLatest,
    }
    if (editing.value) {
      if (props.kind === 'system') {
        await updateAppSystemVersion(props.assetId, editing.value.id, body)
      } else {
        await updateAppSubsystemVersion(props.assetId, editing.value.id, body)
      }
    } else if (props.kind === 'system') {
      await createAppSystemVersion(props.assetId, body)
    } else {
      await createAppSubsystemVersion(props.assetId, body)
    }
    ElMessage.success('已保存')
    formVisible.value = false
    await reload()
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function setLatest(row: AssetVersion) {
  if (props.readonly) return
  try {
    if (props.kind === 'system') await setAppSystemVersionLatest(props.assetId, row.id)
    else await setAppSubsystemVersionLatest(props.assetId, row.id)
    ElMessage.success('已设为最新版本')
    await reload()
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function remove(row: AssetVersion) {
  if (props.readonly) return
  await ElMessageBox.confirm(`删除版本「${row.version}」？`, '确认删除', { type: 'warning' })
  try {
    if (props.kind === 'system') await deleteAppSystemVersion(props.assetId, row.id)
    else await deleteAppSubsystemVersion(props.assetId, row.id)
    ElMessage.success('已删除')
    await reload()
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}
</script>

<style scoped>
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
