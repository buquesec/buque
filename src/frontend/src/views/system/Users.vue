<template>
  <div class="page">
    <div class="page-topbar">
      <h1>人员维护</h1>
      <div class="topbar-actions">
        <el-button v-if="canManageKeys && activeTab === 'users' && can('system.users.import')" @click="openImport">Excel 导入</el-button>
        <el-button v-if="canManageKeys && activeTab === 'integrations'" @click="openCreateIntegration">登记名称</el-button>
        <el-button v-if="canManageKeys" type="primary" @click="openIssue">发密钥</el-button>
        <el-button v-if="(!canManageKeys || activeTab === 'users') && can('system.users.create')" type="primary" @click="openCreate">新建人员</el-button>
      </div>
    </div>
    <el-tabs v-if="canManageKeys" v-model="activeTab" class="user-tabs">
      <el-tab-pane label="人员" name="users" />
      <el-tab-pane label="对接系统" name="integrations" />
    </el-tabs>
    <div v-show="!canManageKeys || activeTab === 'users'" class="page-body user-layout" :class="{ 'tree-hidden': !treeVisible }">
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
            <el-form-item label="用户名">
              <el-input v-model="query.username" clearable placeholder="登录名" style="width: 140px" />
            </el-form-item>
            <el-form-item label="姓名">
              <el-input v-model="query.displayName" clearable placeholder="显示名" style="width: 140px" />
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="query.status" clearable placeholder="全部" style="width: 120px">
                <el-option label="启用" value="ACTIVE" />
                <el-option label="停用" value="DISABLED" />
              </el-select>
            </el-form-item>
            <el-form-item label="角色">
              <el-select v-model="query.roleId" clearable placeholder="全部" style="width: 150px">
                <el-option v-for="r in roles" :key="r.id" :label="r.name" :value="r.id" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="applyQuery">查询</el-button>
              <el-button @click="resetQuery">重置</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <el-card shadow="never" class="proto-card table-card">
          <div v-if="selectedNode" class="filter-tip">
            当前部门：{{ selectedNode.label }}（含下级）· 共 {{ filteredRows.length }} 人
          </div>
          <div class="table-wrap">
            <el-table :data="pagedRows" v-loading="loading" stripe style="width: 100%">
              <el-table-column prop="id" label="ID" width="70" />
              <el-table-column prop="username" label="用户名" width="120" show-overflow-tooltip />
              <el-table-column prop="displayName" label="显示名" width="120" show-overflow-tooltip />
              <el-table-column prop="email" label="邮箱" min-width="160" show-overflow-tooltip />
              <el-table-column label="部门" min-width="120" show-overflow-tooltip>
                <template #default="{ row }">
                  <el-tooltip
                    v-if="row.orgUnitId"
                    :content="orgPath(row.orgUnitId)"
                    placement="top"
                    effect="dark"
                  >
                    <span class="dept-name">{{ orgName(row.orgUnitId) }}</span>
                  </el-tooltip>
                  <span v-else>-</span>
                </template>
              </el-table-column>
              <el-table-column label="角色" min-width="140">
                <template #default="{ row }">
                  <template v-if="(row.roleIds || []).length">
                    <el-tag
                      v-for="rid in row.roleIds"
                      :key="rid"
                      size="small"
                      class="role-chip"
                    >{{ roleName(rid) }}</el-tag>
                  </template>
                  <span v-else class="muted">—</span>
                </template>
              </el-table-column>
              <el-table-column label="状态" width="110">
                <template #default="{ row }">
                  <el-switch
                    v-if="can('system.users.status')"
                    :model-value="row.status === 'ACTIVE'"
                    inline-prompt
                    active-text="启用"
                    inactive-text="停用"
                    @change="(v: string | number | boolean) => onToggleStatus(row, Boolean(v))"
                  />
                  <span v-else>{{ row.status === 'ACTIVE' ? '启用' : '停用' }}</span>
                </template>
              </el-table-column>
              <el-table-column v-if="can('system.users.edit')" label="操作" width="64" fixed="right">
                <template #default="{ row }">
                  <RowOp tip="编辑" :icon="EditPen" @click="openEdit(row)" />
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
        <el-card v-if="canManageKeys" shadow="never" class="proto-card table-card" style="margin-top: 12px">
          <el-table :data="userKeys" v-loading="keysLoading" stripe style="width: 100%">
            <template #empty>
              <span>还没有发放调用密钥。点发密钥，选账号或对接系统。</span>
            </template>
            <el-table-column prop="name" label="名称" min-width="120" show-overflow-tooltip />
            <el-table-column prop="prefix" label="前缀" width="120" />
            <el-table-column prop="bindLabel" label="绑定对象" min-width="160" show-overflow-tooltip />
            <el-table-column label="状态" width="90">
              <template #default="{ row }">{{ row.status === 'ACTIVE' ? '有效' : '已停用' }}</template>
            </el-table-column>
            <el-table-column label="发放时间" width="170">
              <template #default="{ row }">{{ formatTime(row.issuedAt) }}</template>
            </el-table-column>
            <el-table-column v-if="canManageKeys" label="操作" width="64" fixed="right">
              <template #default="{ row }">
                <RowOp v-if="row.status === 'ACTIVE'" tip="停用" :icon="CircleClose" @click="onDisableKey(row)" />
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </div>
    </div>

    <div v-if="canManageKeys && activeTab === 'integrations'" class="page-body">
      <el-card shadow="never" class="proto-card table-card" style="margin-bottom: 12px">
        <el-table :data="integrations" v-loading="integrationsLoading" stripe style="width: 100%">
          <template #empty>
            <span>还没有对接系统。先登记名称，再发密钥。</span>
          </template>
          <el-table-column prop="name" label="名称" min-width="180" show-overflow-tooltip />
          <el-table-column label="登记时间" width="170">
            <template #default="{ row }">{{ formatTime(row.createdAt) }}</template>
          </el-table-column>
        </el-table>
      </el-card>
      <el-card shadow="never" class="proto-card table-card">
        <el-table :data="integrationKeys" v-loading="keysLoading" stripe style="width: 100%">
          <template #empty>
            <span>还没有发放调用密钥。点发密钥，选账号或对接系统。</span>
          </template>
          <el-table-column prop="name" label="名称" min-width="120" show-overflow-tooltip />
          <el-table-column prop="prefix" label="前缀" width="120" />
          <el-table-column prop="bindLabel" label="绑定对象" min-width="140" show-overflow-tooltip />
          <el-table-column label="范围" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">{{ scopeText(row) }}</template>
          </el-table-column>
          <el-table-column label="状态" width="90">
            <template #default="{ row }">{{ row.status === 'ACTIVE' ? '有效' : '已停用' }}</template>
          </el-table-column>
          <el-table-column label="发放时间" width="170">
            <template #default="{ row }">{{ formatTime(row.issuedAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="64" fixed="right">
            <template #default="{ row }">
              <RowOp v-if="row.status === 'ACTIVE'" tip="停用" :icon="CircleClose" @click="onDisableKey(row)" />
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>

    <el-drawer v-model="visible" :title="editing ? '编辑人员' : '新建人员'" size="420px">
      <el-form label-width="90px">
        <el-form-item label="用户名">
          <el-input v-model="form.username" :disabled="!!editing" />
        </el-form-item>
        <el-form-item label="显示名">
          <el-input v-model="form.displayName" />
        </el-form-item>
        <el-form-item label="邮箱">
          <el-input v-model="form.email" />
        </el-form-item>
        <el-form-item label="部门">
          <el-tree-select
            v-model="form.orgUnitId"
            :data="orgTree"
            check-strictly
            filterable
            clearable
            :render-after-expand="false"
            default-expand-all
            placeholder="请选择部门"
            style="width: 100%"
            :props="{ label: 'label', value: 'value', children: 'children' }"
          />
        </el-form-item>
        <el-form-item label="角色">
          <el-select
            v-model="form.roleIds"
            multiple
            filterable
            clearable
            placeholder="可多选"
            style="width: 100%"
          >
            <el-option
              v-for="r in roles"
              :key="r.id"
              :label="r.name"
              :value="r.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-radio-group v-model="form.status">
            <el-radio value="ACTIVE">启用</el-radio>
            <el-radio value="DISABLED">停用</el-radio>
          </el-radio-group>
        </el-form-item>
        <template v-if="!editing">
          <el-form-item label="登录密码">
            <el-input v-model="form.password" type="password" show-password placeholder="默认 Vuln@2026，须符合密码策略" />
          </el-form-item>
        </template>
        <template v-else-if="isEditingSelf">
          <el-divider content-position="left">修改密码（可选）</el-divider>
          <el-form-item label="原密码">
            <el-input v-model="form.oldPassword" type="password" show-password placeholder="修改密码时必填" />
          </el-form-item>
          <el-form-item label="新密码">
            <el-input v-model="form.password" type="password" show-password :placeholder="pwdPlaceholder" />
          </el-form-item>
        </template>
        <template v-else-if="can('system.users.resetPassword')">
          <el-divider content-position="left">管理员重置密码（可选）</el-divider>
          <el-form-item label="重置密码">
            <el-checkbox v-model="form.resetToDefault">重置为默认密码（Vuln@2026）</el-checkbox>
          </el-form-item>
        </template>
        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存</el-button>
        </el-form-item>
      </el-form>
    </el-drawer>

    <el-dialog v-model="importVisible" title="Excel 导入人员" width="520px" destroy-on-close>
      <p class="import-tip">部门编码须已存在</p>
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

    <el-dialog v-model="integrationVisible" title="登记对接系统" width="420px" destroy-on-close>
      <el-form label-width="80px" @submit.prevent>
        <el-form-item label="名称">
          <el-input v-model="integrationName" maxlength="128" placeholder="对接系统名称" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="integrationSaving" @click="saveIntegration">保存</el-button>
        </el-form-item>
      </el-form>
    </el-dialog>

    <el-dialog v-model="issueVisible" title="发密钥" width="520px" destroy-on-close>
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="发给">
          <el-radio-group v-model="issueForm.bindKind">
            <el-radio value="user">账号</el-radio>
            <el-radio value="integration">对接系统</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="issueForm.bindKind === 'user'" label="人员">
          <el-select v-model="issueForm.userId" filterable placeholder="选已启用人员" style="width: 100%">
            <el-option
              v-for="u in activeUsers"
              :key="u.id"
              :label="`${u.displayName}（${u.username}）`"
              :value="u.id"
            />
          </el-select>
        </el-form-item>
        <template v-else>
          <el-form-item label="对接系统">
            <el-select v-model="issueForm.integrationId" filterable placeholder="先登记名称" style="width: 100%">
              <el-option v-for="item in integrations" :key="item.id" :label="item.name" :value="item.id" />
            </el-select>
          </el-form-item>
          <el-form-item label="范围">
            <el-checkbox v-model="issueForm.scopeAll">全部</el-checkbox>
          </el-form-item>
          <el-form-item v-if="!issueForm.scopeAll" label="项目">
            <el-select v-model="issueForm.projectIds" multiple filterable clearable placeholder="可不选" style="width: 100%">
              <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="!issueForm.scopeAll" label="应用系统">
            <el-select v-model="issueForm.appSystemIds" multiple filterable clearable placeholder="可不选" style="width: 100%">
              <el-option v-for="s in appSystems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="!issueForm.scopeAll" label="系统模块">
            <el-select v-model="issueForm.appSubsystemIds" multiple filterable clearable placeholder="可不选" style="width: 100%">
              <el-option v-for="s in appSubsystems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
        </template>
        <el-form-item>
          <el-button type="primary" :loading="issuing" @click="submitIssue">发密钥</el-button>
        </el-form-item>
      </el-form>
    </el-dialog>

    <el-dialog v-model="plainVisible" title="调用密钥" width="520px" :close-on-click-modal="false">
      <p class="import-tip">密钥只显示这一次。关掉后无法再看，请立刻复制保存。</p>
      <el-input :model-value="plainKey" readonly>
        <template #append>
          <el-button @click="copyPlainKey">复制</el-button>
        </template>
      </el-input>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox, type ElTree, type UploadFile } from 'element-plus'
import { CircleClose, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createOpenIntegration,
  createUser,
  disableOpenQueryKey,
  downloadUserImportTemplate,
  getPasswordPolicy,
  importUsersExcel,
  issueIntegrationOpenQueryKey,
  issueUserOpenQueryKey,
  listOpenIntegrations,
  listOpenQueryKeys,
  listOrgUnits,
  listRoles,
  listUsers,
  updateUser,
  type ExcelImportResult,
  type OpenIntegration,
  type OpenQueryKeyRow,
  type OrgUnit,
  type Role,
  type SysUser,
} from '@/api/system'
import { listAppSubsystems, listAppSystems, listProjects, type AppSubsystem, type AppSystem, type ProjectAsset } from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'

const { can } = usePermission()
const userStore = useUserStore()
const canManageKeys = computed(() => (userStore.roles || []).includes('PLATFORM_ADMIN'))
const activeTab = ref('users')
const policyMinLength = ref(8)
const policyHint = ref('')
const pwdPlaceholder = computed(() =>
  policyHint.value ? `${policyHint.value}，不改请留空` : '须符合密码策略，不改请留空',
)

const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)

function openImport() {
  importResult.value = null
  importVisible.value = true
}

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

const allRows = ref<SysUser[]>([])
const orgs = ref<OrgUnit[]>([])
const roles = ref<Role[]>([])
const loading = ref(false)
const visible = ref(false)
const saving = ref(false)
const editing = ref<SysUser | null>(null)
const treeRef = ref<InstanceType<typeof ElTree>>()
const treeFilter = ref('')
const selectedId = ref<number | null>(null)
const selectedNode = ref<SideTreeNode | null>(null)
const page = ref(1)
const pageSize = ref(20)

const query = reactive<{
  username: string
  displayName: string
  status: string
  roleId?: number
}>({
  username: '',
  displayName: '',
  status: '',
})
const applied = reactive<{
  username: string
  displayName: string
  status: string
  roleId?: number
}>({
  username: '',
  displayName: '',
  status: '',
})

const treeVisible = ref(true)

const form = reactive<{
  username: string
  displayName: string
  email: string
  orgUnitId?: number
  status: string
  roleIds: number[]
  password: string
  oldPassword: string
  resetToDefault: boolean
}>({
  username: '',
  displayName: '',
  email: '',
  status: 'ACTIVE',
  roleIds: [],
  password: '',
  oldPassword: '',
  resetToDefault: false,
})

const isEditingSelf = computed(
  () => !!editing.value && userStore.currentUser?.id === editing.value.id,
)

const orgMap = computed(() => new Map(orgs.value.map((o) => [o.id, o])))
const roleMap = computed(() => new Map(roles.value.map((r) => [r.id, r])))

function roleName(id: number) {
  return roleMap.value.get(id)?.name || `角色#${id}`
}

function collectDescendantIds(rootId: number): Set<number> {
  const childrenMap = new Map<number, number[]>()
  for (const o of orgs.value) {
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
  for (const o of orgs.value) {
    nodes.set(o.id, { id: o.id, label: o.name, children: [] })
  }
  const roots: SideTreeNode[] = []
  for (const o of orgs.value) {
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

const orgTree = computed<OrgTreeNode[]>(() => {
  const nodes = new Map<number, OrgTreeNode>()
  for (const o of orgs.value) {
    nodes.set(o.id, { value: o.id, label: o.name, children: [] })
  }
  const roots: OrgTreeNode[] = []
  for (const o of orgs.value) {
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
})

const filteredRows = computed(() => {
  let list = allRows.value
  if (selectedId.value != null) {
    const ids = collectDescendantIds(selectedId.value)
    list = list.filter((u) => u.orgUnitId != null && ids.has(u.orgUnitId))
  }
  const username = applied.username.trim().toLowerCase()
  const displayName = applied.displayName.trim().toLowerCase()
  if (username) list = list.filter((u) => u.username.toLowerCase().includes(username))
  if (displayName) list = list.filter((u) => u.displayName.toLowerCase().includes(displayName))
  if (applied.status) list = list.filter((u) => u.status === applied.status)
  if (applied.roleId != null) {
    list = list.filter((u) => (u.roleIds || []).includes(applied.roleId!))
  }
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

function applyQuery() {
  applied.username = query.username
  applied.displayName = query.displayName
  applied.status = query.status
  applied.roleId = query.roleId
  page.value = 1
}

function resetQuery() {
  query.username = ''
  query.displayName = ''
  query.status = ''
  query.roleId = undefined
  applied.username = ''
  applied.displayName = ''
  applied.status = ''
  applied.roleId = undefined
  page.value = 1
  clearTreeFilter()
}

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

async function load() {
  loading.value = true
  try {
    const [u, o, r] = await Promise.all([listUsers(), listOrgUnits(), listRoles()])
    allRows.value = u.data
    orgs.value = o.data
    roles.value = r.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, {
    username: '',
    displayName: '',
    email: '',
    orgUnitId: selectedId.value ?? orgs.value[0]?.id,
    status: 'ACTIVE',
    roleIds: [],
    password: '',
    oldPassword: '',
    resetToDefault: false,
  })
  visible.value = true
}

function openEdit(row: SysUser) {
  editing.value = row
  Object.assign(form, {
    username: row.username,
    displayName: row.displayName,
    email: row.email || '',
    orgUnitId: row.orgUnitId,
    status: row.status === 'ACTIVE' ? 'ACTIVE' : 'DISABLED',
    roleIds: [...(row.roleIds || [])],
    password: '',
    oldPassword: '',
    resetToDefault: false,
  })
  visible.value = true
}

async function onToggleStatus(row: SysUser, enabled: boolean) {
  try {
    await updateUser(row.id, { status: enabled ? 'ACTIVE' : 'DISABLED' })
    row.status = enabled ? 'ACTIVE' : 'DISABLED'
    ElMessage.success(enabled ? '已启用' : '已停用')
  } catch (e) {
    ElMessage.error((e as Error).message)
    load()
  }
}

async function save() {
  if (!form.displayName.trim() || (!editing.value && !form.username.trim())) {
    ElMessage.warning('请填写必填项')
    return
  }
  const pwd = form.password.trim()
  if (pwd && pwd.length < policyMinLength.value) {
    ElMessage.warning(policyHint.value || `密码至少 ${policyMinLength.value} 位`)
    return
  }
  if (editing.value && isEditingSelf.value && pwd && !form.oldPassword.trim()) {
    ElMessage.warning('修改本人密码需填写原密码')
    return
  }
  saving.value = true
  try {
    if (editing.value) {
      const payload: Parameters<typeof updateUser>[1] = {
        displayName: form.displayName,
        email: form.email,
        orgUnitId: form.orgUnitId ?? null,
        status: form.status,
        roleIds: form.roleIds,
      }
      const resetPwd = !isEditingSelf.value && form.resetToDefault
      if (pwd) {
        payload.password = pwd
        if (isEditingSelf.value) {
          payload.oldPassword = form.oldPassword.trim()
        } else {
          payload.adminReset = true
        }
      } else if (resetPwd) {
        payload.adminReset = true
      }
      await updateUser(editing.value.id, payload)
      ElMessage.success(
        resetPwd
          ? '已更新（密码已重置为 Vuln@2026）'
          : pwd
            ? '已更新（含密码）'
            : '已更新',
      )
    } else {
      await createUser({
        username: form.username,
        displayName: form.displayName,
        email: form.email,
        orgUnitId: form.orgUnitId,
        status: form.status,
        roleIds: form.roleIds,
        ...(pwd ? { password: pwd } : {}),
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
    await downloadUserImportTemplate()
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
    const { data } = await importUsersExcel(raw)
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

const keysLoading = ref(false)
const integrationsLoading = ref(false)
const allKeys = ref<OpenQueryKeyRow[]>([])
const integrations = ref<OpenIntegration[]>([])
const userKeys = computed(() => allKeys.value.filter((k) => k.bindType === 'USER'))
const integrationKeys = computed(() => allKeys.value.filter((k) => k.bindType === 'INTEGRATION'))
const activeUsers = computed(() => allRows.value.filter((u) => u.status === 'ACTIVE'))

const integrationVisible = ref(false)
const integrationSaving = ref(false)
const integrationName = ref('')

const issueVisible = ref(false)
const issuing = ref(false)
const issueForm = reactive({
  bindKind: 'user' as 'user' | 'integration',
  userId: undefined as number | undefined,
  integrationId: undefined as number | undefined,
  scopeAll: false,
  projectIds: [] as number[],
  appSystemIds: [] as number[],
  appSubsystemIds: [] as number[],
})
const projects = ref<ProjectAsset[]>([])
const appSystems = ref<AppSystem[]>([])
const appSubsystems = ref<AppSubsystem[]>([])

const plainVisible = ref(false)
const plainKey = ref('')

function formatTime(value?: string) {
  if (!value) return '-'
  return value.replace('T', ' ').slice(0, 19)
}

function scopeText(row: OpenQueryKeyRow) {
  if (row.scopeAll) return '全部'
  const labels = (row.scopes || []).map((s) => s.label).filter(Boolean)
  return labels.length ? labels.join('、') : '未勾范围'
}

async function loadKeys() {
  if (!canManageKeys.value) return
  keysLoading.value = true
  try {
    const { data } = await listOpenQueryKeys()
    allKeys.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    keysLoading.value = false
  }
}

async function loadIntegrations() {
  if (!canManageKeys.value) return
  integrationsLoading.value = true
  try {
    const { data } = await listOpenIntegrations()
    integrations.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    integrationsLoading.value = false
  }
}

function openCreateIntegration() {
  integrationName.value = ''
  integrationVisible.value = true
}

async function saveIntegration() {
  const name = integrationName.value.trim()
  if (!name) {
    ElMessage.warning('请填写对接系统名称')
    return
  }
  integrationSaving.value = true
  try {
    await createOpenIntegration(name)
    integrationVisible.value = false
    ElMessage.success('已登记')
    await loadIntegrations()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    integrationSaving.value = false
  }
}

async function openIssue() {
  issueForm.bindKind = activeTab.value === 'integrations' ? 'integration' : 'user'
  issueForm.userId = undefined
  issueForm.integrationId = undefined
  issueForm.scopeAll = false
  issueForm.projectIds = []
  issueForm.appSystemIds = []
  issueForm.appSubsystemIds = []
  issueVisible.value = true
  if (!integrations.value.length) {
    await loadIntegrations()
  }
  try {
    const [p, s, sub] = await Promise.all([listProjects(), listAppSystems(), listAppSubsystems()])
    projects.value = p.data
    appSystems.value = s.data
    appSubsystems.value = sub.data
  } catch {
    // 范围下拉失败时仍可给账号发密钥
  }
}

async function submitIssue() {
  issuing.value = true
  try {
    let issued: OpenQueryKeyRow
    if (issueForm.bindKind === 'user') {
      if (!issueForm.userId) {
        ElMessage.warning('请选择已启用人员')
        return
      }
      issued = (await issueUserOpenQueryKey(issueForm.userId)).data
    } else {
      if (!issueForm.integrationId) {
        ElMessage.warning('请选择对接系统')
        return
      }
      if (
        !issueForm.scopeAll &&
        !issueForm.projectIds.length &&
        !issueForm.appSystemIds.length &&
        !issueForm.appSubsystemIds.length
      ) {
        ElMessage.warning('请勾选全部，或指定项目、应用系统、系统模块')
        return
      }
      issued = (
        await issueIntegrationOpenQueryKey(issueForm.integrationId, {
          scopeAll: issueForm.scopeAll,
          projectIds: issueForm.scopeAll ? [] : issueForm.projectIds,
          appSystemIds: issueForm.scopeAll ? [] : issueForm.appSystemIds,
          appSubsystemIds: issueForm.scopeAll ? [] : issueForm.appSubsystemIds,
        })
      ).data
    }
    issueVisible.value = false
    plainKey.value = issued.plainKey || ''
    plainVisible.value = true
    await loadKeys()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    issuing.value = false
  }
}

async function copyPlainKey() {
  try {
    await navigator.clipboard.writeText(plainKey.value)
    ElMessage.success('已复制')
  } catch {
    ElMessage.warning('复制失败，请手动选中保存')
  }
}

async function onDisableKey(row: OpenQueryKeyRow) {
  try {
    await ElMessageBox.confirm('停用后这把密钥不能再查。', '停用密钥', { type: 'warning' })
  } catch {
    return
  }
  try {
    await disableOpenQueryKey(row.id)
    ElMessage.success('已停用')
    await loadKeys()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

watch(activeTab, (tab) => {
  if (tab === 'integrations') {
    loadIntegrations()
    loadKeys()
  }
})

onMounted(async () => {
  load()
  if (canManageKeys.value) {
    loadKeys()
    loadIntegrations()
  }
  try {
    const { data } = await getPasswordPolicy()
    policyMinLength.value = data.minLength || 8
    policyHint.value = data.hint || ''
  } catch {
    // optional
  }
})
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
.user-tabs {
  margin: 0 0 8px;
}
.import-tip {
  margin: 0 0 12px;
  color: #6b7280;
  font-size: 13px;
  line-height: 1.5;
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
.user-layout {
  display: grid;
  grid-template-columns: minmax(200px, 240px) minmax(0, 1fr);
  gap: 12px;
  align-items: start;
  min-width: 0;
}
.user-layout.tree-hidden {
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
.role-chip {
  margin-right: 4px;
  margin-bottom: 2px;
}
.muted {
  color: #9ca3af;
}
@media (max-width: 960px) {
  .user-layout,
  .user-layout.tree-hidden {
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
