<template>
  <div class="page">
    <div class="page-topbar">
      <h1>漏洞标签</h1>
      <div class="toolbar-actions">
        <el-button type="primary" @click="openCreate">新增标签</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never">
        <p class="hint">停用后不可再标记。已标记的仍然显示。仍被漏洞使用的标签不可删除。</p>
        <el-table :data="rows" v-loading="loading" stripe>
          <el-table-column label="名称" min-width="160">
            <template #default="{ row }">
              <span class="tag-chip" :style="tagChipStyle(row.color)">{{ row.name }}</span>
            </template>
          </el-table-column>
          <el-table-column label="颜色" width="140">
            <template #default="{ row }">
              <el-color-picker :model-value="row.color" @change="(c: string | null) => changeColor(row, c)" />
            </template>
          </el-table-column>
          <el-table-column label="启用" width="100">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled" @change="(v: boolean) => changeEnabled(row, v)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="64">
            <template #default="{ row }">
              <RowOp tip="删除" :icon="Delete" type="danger" @click="remove(row)" />
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>
    <el-dialog v-model="visible" title="新增标签" width="420px" destroy-on-close>
      <el-form label-width="72px">
        <el-form-item label="名称" required>
          <el-input v-model="form.name" maxlength="32" show-word-limit />
        </el-form-item>
        <el-form-item label="颜色">
          <el-color-picker v-model="form.color" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="visible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="create">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import { createVulnTag, deleteVulnTag, listVulnTags, updateVulnTag, type VulnTag } from '@/api/tag'
import { tagChipStyle } from '@/utils/tagStyle'

const rows = ref<VulnTag[]>([])
const loading = ref(false)
const visible = ref(false)
const saving = ref(false)
const form = reactive({ name: '', color: '#1B3A5F' })

async function load() {
  loading.value = true
  try {
    const { data } = await listVulnTags(false)
    rows.value = data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  form.name = ''
  form.color = '#1B3A5F'
  visible.value = true
}

async function create() {
  if (!form.name.trim()) {
    ElMessage.warning('请填写标签名称')
    return
  }
  saving.value = true
  try {
    await createVulnTag({ name: form.name.trim(), color: form.color, catalog: true })
    ElMessage.success('已新增')
    visible.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function changeColor(row: VulnTag, color: string | null) {
  if (!color) return
  try {
    await updateVulnTag(row.id, { color })
    row.color = color
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function changeEnabled(row: VulnTag, enabled: boolean) {
  try {
    await updateVulnTag(row.id, { enabled })
    row.enabled = enabled
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function remove(row: VulnTag) {
  try {
    await ElMessageBox.confirm(`删除标签「${row.name}」？`, '删除标签', { type: 'warning' })
  } catch {
    return
  }
  try {
    await deleteVulnTag(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(load)
</script>

<style scoped>
.hint {
  margin: 0 0 12px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.tag-chip {
  display: inline-flex;
  align-items: center;
  height: 24px;
  padding: 0 10px;
  border: 1px solid transparent;
  border-radius: 4px;
  font-size: 12px;
  line-height: 1;
}
</style>
