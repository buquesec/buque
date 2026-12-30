<template>
  <div class="page">
    <div class="page-topbar">
      <h1>组织架构</h1>
      <div class="topbar-actions">
        <el-button v-if="can('system.org.import')" @click="importVisible = true">Excel 导入</el-button>
        <el-button v-if="can('system.org.create')" type="primary" @click="openCreate">新建部门</el-button>
      </div>
    </div>
    <div class="page-body org-layout" :class="{ 'tree-hidden': !treeVisible }">
      <el-card v-if="treeVisible" shadow="never" class="proto-card tree-panel">
        <template #header>
          <div class="panel-head">
            <span>组织树</span>
            <div class="panel-actions">
              <el-button link type="primary" @click="clearTreeFilter">全部</el-button>
              <el-button link type="primary" @click="treeVisible = false">隐藏组织树</el-button>
            </div>
          </div>
        </template>
        <el-input
          v-model="treeFilter"
          clearable
          placeholder="筛选树节点"
          style="margin-bottom: 8px"
        />
        <el-tree
          ref="treeRef"
          :data="sideTree"
          node-key="id"
          highlight-current
          default-expand-all
          :expand-on-click-node="false"
          :filter-node-method="filterTreeNode"
          :props="{ label: 'label', children: 'children' }"
          @node-click="onTreeClick"
        />
      </el-card>
      <button
        v-else
        type="button"
        class="tree-reopen"
        title="打开组织树"
        @click="treeVisible = true"
      >
        打开组织树
      </button>

      <div class="main-panel">
        <el-card shadow="never" class="proto-card query-card" style="margin-bottom: 12px">
          <el-form class="query-form" @submit.prevent>
            <el-form-item label="编码">
              <el-input v-model="query.code" clearable placeholder="部门编码" style="width: 140px" />
            </el-form-item>
            <el-form-item label="名称">
              <el-input v-model="query.name" clearable placeholder="部门名称" style="width: 160px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="applyQuery">查询</el-button>
              <el-button @click="resetQuery">重置</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <el-card shadow="never" class="proto-card table-card">
          <div v-if="selectedNode" class="filter-tip">
            当前筛选：{{ selectedNode.label }}（含下级）· 共 {{ filteredRows.length }} 条
          </div>
          <div class="table-wrap">
            <el-table :data="pagedRows" v-loading="loading" stripe style="width: 100%">
              <el-table-column prop="id" label="ID" width="70" />
              <el-table-column prop="code" label="编码" width="140" show-overflow-tooltip />
              <el-table-column prop="name" label="名称" min-width="140" show-overflow-tooltip />
              <el-table-column label="上级部门" min-width="140" show-overflow-tooltip>
                <template #default="{ row }">
                  <el-tooltip
                    v-if="row.parentId"
                    :content="orgPath(row.parentId)"
                    placement="top"
                    effect="dark"
                  >
                    <span class="dept-name">{{ orgName(row.parentId) }}</span>
                  </el-tooltip>
                  <span v-else class="muted">（根节点）</span>
                </template>
              </el-table-column>
              <el-table-column
                v-if="can('system.org.edit') || can('system.org.delete')"
                label="操作"
                :width="36 + ((can('system.org.edit') ? 1 : 0) + (can('system.org.delete') ? 1 : 0)) * 28"
                fixed="right"
              >
                <template #default="{ row }">
                  <div class="row-ops">
                    <RowOp v-if="can('system.org.edit')" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
                    <RowOp v-if="can('system.org.delete')" tip="删除" :icon="Delete" type="danger" @click="onDelete(row)" />
                  </div>
                </template>
              </el-table-column>
            </el-table>
          </div>
          <div class="pager-bar">
            <el-pagination
              background
              layout="total, sizes, prev, pager, next, jumper"
              :total="filteredRows.length"
              v-model:page-size="pageSize"
              v-model:current-page="page"
              :page-sizes="[10, 20, 50]"
            />
          </div>
        </el-card>
      </div>
    </div>

    <el-drawer v-model="visible" :title="editing ? '编辑部门' : '新建部门'" size="420px">
      <el-form label-width="90px">
        <el-form-item label="编码">
          <el-input v-model="form.code" :disabled="!!editing" />
        </el-form-item>
        <el-form-item label="名称">
          <el-input v-model="form.name" />
        </el-form-item>
        <el-form-item label="上级部门">
          <el-tree-select
            v-model="form.parentId"
            :data="parentTreeOptions"
            check-strictly
            filterable
            clearable
            default-expand-all
            placeholder="请选择上级部门（可空为根）"
            style="width: 100%"
            :props="{ label: 'label', value: 'value', children: 'children' }"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存</el-button>
        </el-form-item>
      </el-form>
    </el-drawer>

    <el-dialog v-model="importVisible" title="Excel 导入组织架构" width="520px" destroy-on-close>
      <div class="import-actions">
        <el-button @click="onDownloadTemplate">下载模板与示例</el-button>
        <el-upload
          :show-file-list="false"
          :auto-upload="false"
          accept=".xlsx"
          :on-change="onImportFile"
        >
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
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox, type ElTree, type UploadFile } from 'element-plus'
import { Delete, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createOrgUnit,
  deleteOrgUnit,
  downloadOrgImportTemplate,
  importOrgUnits,
  listOrgUnits,
  updateOrgUnit,
  type ExcelImportResult,
  type OrgUnit,
} from '@/api/system'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()

const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)

interface OrgTreeNode {
  value: number
  label: string
  children?: OrgTreeNode[]
}

interface SideTreeNode {
  id: number
  label: string
  children?: SideTreeNode[]
}

const allRows = ref<OrgUnit[]>([])
const loading = ref(false)
const visible = ref(false)
const saving = ref(false)
const editing = ref<OrgUnit | null>(null)
const treeRef = ref<InstanceType<typeof ElTree>>()
const treeFilter = ref('')
const treeVisible = ref(true)
const selectedId = ref<number | null>(null)
const selectedNode = ref<SideTreeNode | null>(null)
const page = ref(1)
const pageSize = ref(20)
const query = reactive({ code: '', name: '' })
const applied = reactive({ code: '', name: '' })

const form = reactive<{
  code: string
  name: string
  parentId?: number
}>({ code: '', name: '' })

const orgMap = computed(() => new Map(allRows.value.map((o) => [o.id, o])))

function collectDescendantIds(rootId: number): Set<number> {
  const childrenMap = new Map<number, number[]>()
  for (const o of allRows.value) {
    if (!o.parentId) continue
    const list = childrenMap.get(o.parentId) || []
    list.push(o.id)
    childrenMap.set(o.parentId, list)
  }
  const out = new Set<number>()
  const walk = (id: number) => {
    if (out.has(id)) return
    out.add(id)
    for (const c of childrenMap.get(id) || []) walk(c)
  }
  walk(rootId)
  return out
}

const sideTree = computed<SideTreeNode[]>(() => {
  const nodes = new Map<number, SideTreeNode>()
  for (const o of allRows.value) {
    nodes.set(o.id, { id: o.id, label: o.name, children: [] })
  }
  const roots: SideTreeNode[] = []
  for (const o of allRows.value) {
    const node = nodes.get(o.id)!
    if (o.parentId && nodes.has(o.parentId)) {
      nodes.get(o.parentId)!.children!.push(node)
    } else {
      roots.push(node)
    }
  }
  const prune = (list: SideTreeNode[]) => {
    for (const n of list) {
      if (n.children && n.children.length) prune(n.children)
      else delete n.children
    }
  }
  prune(roots)
  return roots
})

function buildTree(excludeId?: number): OrgTreeNode[] {
  const nodes = new Map<number, OrgTreeNode>()
  for (const o of allRows.value) {
    if (excludeId && o.id === excludeId) continue
    nodes.set(o.id, { value: o.id, label: o.name, children: [] })
  }
  const roots: OrgTreeNode[] = []
  for (const o of allRows.value) {
    if (excludeId && o.id === excludeId) continue
    const node = nodes.get(o.id)!
    if (o.parentId && nodes.has(o.parentId)) {
      nodes.get(o.parentId)!.children!.push(node)
    } else {
      roots.push(node)
    }
  }
  const prune = (list: OrgTreeNode[]) => {
    for (const n of list) {
      if (n.children && n.children.length) prune(n.children)
      else delete n.children
    }
  }
  prune(roots)
  return roots
}

const parentTreeOptions = computed(() => buildTree(editing.value?.id))

const filteredRows = computed(() => {
  let list = allRows.value
  if (selectedId.value != null) {
    const ids = collectDescendantIds(selectedId.value)
    list = list.filter((r) => ids.has(r.id))
  }
  const code = applied.code.trim().toLowerCase()
  const name = applied.name.trim().toLowerCase()
  if (code) list = list.filter((r) => r.code.toLowerCase().includes(code))
  if (name) list = list.filter((r) => r.name.toLowerCase().includes(name))
  return list
})

const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredRows.value.slice(start, start + pageSize.value)
})

watch(filteredRows, () => {
  const maxPage = Math.max(1, Math.ceil(filteredRows.value.length / pageSize.value) || 1)
  if (page.value > maxPage) page.value = maxPage
})

watch(pageSize, () => {
  page.value = 1
})

function orgName(id?: number) {
  if (!id) return '-'
  return orgMap.value.get(id)?.name || `部门#${id}`
}

function orgPath(id?: number) {
  if (!id) return '-'
  const map = orgMap.value
  const names: string[] = []
  let cur = map.get(id)
  const guard = new Set<number>()
  while (cur && !guard.has(cur.id)) {
    guard.add(cur.id)
    names.unshift(cur.name)
    cur = cur.parentId ? map.get(cur.parentId) : undefined
  }
  return names.join(' / ') || '-'
}

function filterTreeNode(value: string, data: SideTreeNode) {
  if (!value) return true
  return data.label.toLowerCase().includes(value.toLowerCase())
}

watch(treeFilter, (v) => {
  treeRef.value?.filter(v)
})

function onTreeClick(data: SideTreeNode) {
  selectedId.value = data.id
  selectedNode.value = data
  page.value = 1
}

function clearTreeFilter() {
  selectedId.value = null
  selectedNode.value = null
  treeRef.value?.setCurrentKey(undefined)
}

function applyQuery() {
  applied.code = query.code
  applied.name = query.name
  page.value = 1
}

function resetQuery() {
  query.code = ''
  query.name = ''
  applied.code = ''
  applied.name = ''
  page.value = 1
  clearTreeFilter()
}

async function load() {
  loading.value = true
  try {
    allRows.value = (await listOrgUnits()).data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, {
    code: '',
    name: '',
    parentId: selectedId.value ?? allRows.value.find((r) => !r.parentId)?.id,
  })
  visible.value = true
}

function openEdit(row: OrgUnit) {
  editing.value = row
  Object.assign(form, {
    code: row.code,
    name: row.name,
    parentId: row.parentId,
  })
  visible.value = true
}

async function onDelete(row: OrgUnit) {
  try {
    await ElMessageBox.confirm(`确认删除部门「${row.name}」？有子部门或人员时不可删。`, '删除确认', {
      type: 'warning',
    })
    await deleteOrgUnit(row.id)
    ElMessage.success('已删除')
    if (selectedId.value === row.id) clearTreeFilter()
    load()
  } catch (e) {
    if (e === 'cancel') return
    ElMessage.error((e as Error).message)
  }
}

async function save() {
  if (!form.name.trim() || (!editing.value && !form.code.trim())) {
    ElMessage.warning('请填写编码和名称')
    return
  }
  saving.value = true
  try {
    if (editing.value) {
      await updateOrgUnit(editing.value.id, {
        name: form.name,
        parentId: form.parentId ?? null,
      })
      ElMessage.success('已更新')
    } else {
      await createOrgUnit({
        code: form.code,
        name: form.name,
        parentId: form.parentId,
      })
      ElMessage.success('已创建')
    }
    visible.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function onDownloadTemplate() {
  try {
    await downloadOrgImportTemplate()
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
    const { data } = await importOrgUnits(raw)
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

onMounted(load)
</script>

<style scoped>
.page {
  min-width: 0;
  overflow-x: hidden;
}
.topbar-actions {
  display: flex;
  gap: 8px;
  align-items: center;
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
.org-layout {
  display: grid;
  grid-template-columns: minmax(200px, 240px) minmax(0, 1fr);
  gap: 12px;
  align-items: start;
  min-width: 0;
}
.org-layout.tree-hidden {
  grid-template-columns: 28px minmax(0, 1fr);
}
.tree-reopen {
  width: 28px;
  min-height: 120px;
  padding: 10px 0;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg-elevated);
  color: var(--accent);
  font-size: 12px;
  line-height: 1.2;
  writing-mode: vertical-rl;
  letter-spacing: 2px;
  cursor: pointer;
}
.tree-reopen:hover {
  background: rgba(45, 212, 191, 0.08);
  border-color: rgba(45, 212, 191, 0.35);
}
.tree-panel {
  position: sticky;
  top: 12px;
  max-height: calc(100vh - 140px);
  overflow: auto;
  min-width: 0;
}
.tree-panel :deep(.el-tree-node__label) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.main-panel {
  min-width: 0;
  overflow: hidden;
}
.query-form {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: flex-end;
}
.query-form :deep(.el-form-item) {
  margin-bottom: 8px;
  margin-right: 0;
}
.table-card {
  min-width: 0;
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
}
.pager-bar {
  margin-top: 14px;
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
}
.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.panel-actions {
  display: flex;
  align-items: center;
  gap: 2px;
}
.filter-tip {
  margin-bottom: 10px;
  font-size: 13px;
  color: #6b7280;
}
.dept-name {
  color: #0969da;
  cursor: default;
  border-bottom: 1px dashed #96c6f2;
}
.muted {
  color: #656d76;
}
@media (max-width: 960px) {
  .org-layout,
  .org-layout.tree-hidden {
    grid-template-columns: 1fr;
  }
  .tree-panel {
    position: static;
    max-height: 240px;
  }
  .tree-reopen {
    writing-mode: horizontal-tb;
    width: 100%;
    min-height: auto;
    padding: 8px;
    letter-spacing: 0;
  }
}
</style>
