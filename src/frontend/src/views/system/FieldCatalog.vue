<template>
  <div class="page">
    <div class="page-topbar">
      <h1>漏洞字段目录</h1>
      <el-button v-if="canEdit && activeTab === 'ext'" type="primary" @click="openCreate">新增字段</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <el-tabs v-model="activeTab">
          <el-tab-pane label="扩展字段" name="ext">
            <el-table :data="rows" stripe>
          <el-table-column prop="fieldKey" label="标识" width="150" />
          <el-table-column prop="label" label="显示名" min-width="140" />
          <el-table-column label="类型" width="100">
            <template #default="{ row }">{{ typeLabel(row.fieldType) }}</template>
          </el-table-column>
          <el-table-column label="适用来源" min-width="180">
            <template #default="{ row }">{{ appliesLabel(row.appliesTo) }}</template>
          </el-table-column>
          <el-table-column label="必填" width="70" align="center">
            <template #default="{ row }">{{ row.required ? '是' : '—' }}</template>
          </el-table-column>
          <el-table-column label="列表" width="70" align="center">
            <template #default="{ row }">{{ row.listVisible ? '是' : '—' }}</template>
          </el-table-column>
          <el-table-column label="筛选" width="70" align="center">
            <template #default="{ row }">{{ row.filterable ? '是' : '—' }}</template>
          </el-table-column>
          <el-table-column label="启用" width="80">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small" effect="plain">
                {{ row.enabled ? '启用' : '停用' }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="预置" width="70" align="center">
            <template #default="{ row }">{{ row.builtin ? '是' : '—' }}</template>
          </el-table-column>
          <el-table-column v-if="canEdit" label="操作" width="92" fixed="right">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="编辑" :icon="EditPen" @click="openEdit(row)" />
                <RowOp
                  :tip="row.builtin ? '内置项不能删除' : '删除'"
                  :icon="Delete"
                  type="danger"
                  :disabled="!!row.builtin"
                  @click="remove(row)"
                />
              </div>
            </template>
          </el-table-column>
            </el-table>
          </el-tab-pane>
          <el-tab-pane label="核心字段" name="core">
            <el-table :data="coreRows" stripe>
              <el-table-column prop="code" label="标识" width="180" />
              <el-table-column prop="label" label="显示名" width="150" />
              <el-table-column prop="storage" label="存储" width="160" />
              <el-table-column prop="hint" label="说明" min-width="280" />
            </el-table>
          </el-tab-pane>
        </el-tabs>
      </el-card>
    </div>

    <el-dialog v-model="dlg" :title="form.id ? '编辑字段' : '新增字段'" width="520px">
      <el-form label-width="100px">
        <el-form-item label="标识" required>
          <el-input
            v-model="form.fieldKey"
            :disabled="!!form.builtin"
            placeholder="字母开头，如 RB、requestUrl"
          />
        </el-form-item>
        <el-form-item label="显示名" required>
          <el-input v-model="form.label" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="form.fieldType" style="width: 100%">
            <el-option label="单行文本" value="TEXT" />
            <el-option label="多行文本" value="TEXTAREA" />
            <el-option label="数字" value="NUMBER" />
            <el-option label="枚举" value="ENUM" />
            <el-option label="URL" value="URL" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.fieldType === 'ENUM'" label="选项" required>
          <el-select v-model="form.options" multiple filterable allow-create style="width: 100%" />
        </el-form-item>
        <el-form-item label="适用来源">
          <el-select v-model="form.appliesTo" multiple clearable style="width: 100%">
            <el-option label="全部来源" value="*" />
            <el-option v-for="s in sourceTypes" :key="s.code" :label="s.name" :value="s.code" />
          </el-select>
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="排序">
          <el-input-number v-model="form.sortOrder" :min="0" :max="9999" />
        </el-form-item>
        <el-form-item label="必填">
          <el-switch v-model="form.required" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" />
        </el-form-item>
        <el-form-item label="列表显示">
          <el-switch v-model="form.listVisible" />
        </el-form-item>
        <el-form-item label="可筛选">
          <el-switch v-model="form.filterable" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createVulnFieldDef,
  deleteVulnFieldDef,
  listVulnFieldCatalog,
  updateVulnFieldDef,
  type CoreVulnField,
} from '@/api/system'
import { listSourceTypes, type SourceType } from '@/api/asset'
import type { VulnFieldDef } from '@/api/vuln'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()
const canEdit = computed(() => can('system.field-catalog.edit'))
const loading = ref(false)
const saving = ref(false)
const rows = ref<VulnFieldDef[]>([])
const coreRows = ref<CoreVulnField[]>([])
const activeTab = ref<'ext' | 'core'>('ext')
const sourceTypes = ref<SourceType[]>([])
const dlg = ref(false)
const form = reactive<VulnFieldDef>({
  fieldKey: '',
  label: '',
  fieldType: 'TEXT',
  options: [],
  appliesTo: ['*'],
  required: false,
  listVisible: true,
  filterable: false,
  enabled: true,
  sortOrder: 200,
  description: '',
})

function typeLabel(t?: string) {
  return ({ TEXT: '文本', TEXTAREA: '多行', NUMBER: '数字', ENUM: '枚举', URL: 'URL' } as Record<string, string>)[t || ''] || t || '-'
}

function appliesLabel(codes?: string[]) {
  if (!codes?.length || codes.includes('*')) return '全部'
  const map = Object.fromEntries(sourceTypes.value.map((s) => [s.code, s.name]))
  return codes.map((c) => map[c] || c).join('、')
}

function resetForm() {
  form.id = undefined
  form.fieldKey = ''
  form.label = ''
  form.fieldType = 'TEXT'
  form.options = []
  form.appliesTo = ['*']
  form.required = false
  form.listVisible = true
  form.filterable = false
  form.enabled = true
  form.builtin = false
  form.sortOrder = 200
  form.description = ''
}

function openCreate() {
  resetForm()
  dlg.value = true
}

function openEdit(row: VulnFieldDef) {
  Object.assign(form, {
    ...row,
    options: [...(row.options || [])],
    appliesTo: [...(row.appliesTo || ['*'])],
  })
  dlg.value = true
}

async function load() {
  loading.value = true
  try {
    const [a, s] = await Promise.all([listVulnFieldCatalog(), listSourceTypes()])
    coreRows.value = a.data?.coreFields || []
    rows.value = a.data?.fields || []
    sourceTypes.value = s.data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

const KEY_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/

async function save() {
  if (!form.fieldKey || !form.label) {
    ElMessage.warning('请填写标识和显示名')
    return
  }
  if (!form.builtin && !KEY_PATTERN.test(form.fieldKey)) {
    ElMessage.warning('标识须以字母开头，可含字母、数字、下划线，如 RB、requestUrl')
    return
  }
  saving.value = true
  try {
    const body = {
      fieldKey: form.fieldKey,
      label: form.label,
      fieldType: form.fieldType,
      options: form.options,
      appliesTo: form.appliesTo?.length ? form.appliesTo : ['*'],
      required: form.required,
      listVisible: form.listVisible,
      filterable: form.filterable,
      enabled: form.enabled,
      sortOrder: form.sortOrder,
      description: form.description,
    }
    if (form.id) {
      await updateVulnFieldDef(form.id, body)
    } else {
      await createVulnFieldDef(body)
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

async function remove(row: VulnFieldDef) {
  if (!row.id) return
  try {
    await ElMessageBox.confirm(`删除字段「${row.label}」？已有数据不会删，仅不再作为目录字段。`, '删除', {
      type: 'warning',
    })
  } catch {
    return
  }
  try {
    await deleteVulnFieldDef(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(load)
</script>

<style scoped>
:deep(.el-tabs__header) {
  margin-bottom: 12px;
}
</style>
