<template>
  <div class="page">
    <div class="page-topbar">
      <h1>角色权限</h1>
    </div>
    <div class="page-body">
      <div class="role-layout" v-loading="bootLoading">
        <el-card shadow="never" class="proto-card role-list-card">
          <template #header>
            <div class="card-head">
              <span>角色列表</span>
              <el-button v-if="can('system.roles.create')" type="primary" link @click="openCreateRole">+ 自定义角色</el-button>
            </div>
          </template>
          <div
            v-for="r in roles"
            :key="r.id"
            class="role-item"
            :class="{ selected: selectedId === r.id }"
            @click="selectRole(r.id)"
          >
            <div class="role-item-main">
              <div class="role-item-name">{{ r.name }}</div>
              <div class="role-item-meta">{{ r.memberCount || 0 }} 人</div>
            </div>
            <div v-if="selectedId === r.id" class="role-item-actions" @click.stop>
              <el-tooltip v-if="can('system.roles.edit')" content="修改" placement="top">
                <el-button link type="primary" :icon="EditPen" @click="openEditRole(r)" />
              </el-tooltip>
              <el-tooltip v-if="can('system.roles.delete') && r.code !== 'PLATFORM_ADMIN'" content="删除" placement="top">
                <el-button link type="danger" :icon="Delete" @click="removeRole(r)" />
              </el-tooltip>
            </div>
          </div>
          <el-empty v-if="!roles.length" description="暂无角色" :image-size="64" />
        </el-card>

        <el-card shadow="never" class="proto-card role-detail-card" v-if="selectedId">
          <div class="detail-title">
            <span>{{ detail?.name || '角色配置' }}</span>
          </div>

          <el-tabs v-model="activeTab">
            <el-tab-pane label="菜单范围" name="menu">
              <div class="tab-grid">
                <div>
                  <div class="section-label">功能菜单（模块 → 页面 → 按钮）</div>
                  <el-tree
                    ref="menuTreeRef"
                    :data="menuCatalog"
                    node-key="code"
                    show-checkbox
                    check-strictly
                    default-expand-all
                    :props="{ label: 'label', children: 'children' }"
                    class="perm-tree"
                    @check="onMenuCheck"
                  >
                    <template #default="{ data }">
                      <span class="tree-node">
                        <span>{{ data.label }}</span>
                        <el-tag v-if="data.type === 'button'" size="small" type="info" effect="plain">按钮</el-tag>
                        <el-tag v-else-if="data.type === 'page'" size="small" effect="plain">页面</el-tag>
                      </span>
                    </template>
                  </el-tree>
                </div>
                <div class="hint-box">
                  <div class="section-label">说明</div>
                  <p>未勾选的菜单不显示。取消按钮权限不会取消页面权限。存在进行中工单时须按流程办理；「强制改状态」可绕过工单。</p>
                </div>
              </div>
            </el-tab-pane>

            <el-tab-pane label="数据权限" name="data">
              <div class="tab-grid">
                <div>
                  <div class="section-label">漏洞 / 资产数据范围</div>
                  <el-radio-group v-model="form.scopeMode" class="scope-mode">
                    <el-radio value="ALL">全量可见</el-radio>
                    <el-radio value="LIMITED">限定范围</el-radio>
                  </el-radio-group>

                  <div v-if="form.scopeMode === 'LIMITED'" class="scope-dims">
                    <div class="section-label">限定维度</div>
                    <el-form label-position="top">
                      <el-form-item label="部门">
                        <el-radio-group v-model="form.orgScopeMode" class="org-scope-mode">
                          <el-radio value="TREE">指定部门及全部下级</el-radio>
                          <el-radio value="EXACT">仅指定部门（勾选联动，下级可再取消）</el-radio>
                          <el-radio value="SELF_TREE">本人部门及下级</el-radio>
                          <el-radio value="SELF">仅本人部门</el-radio>
                        </el-radio-group>
                        <el-tree-select
                          v-if="form.orgScopeMode === 'TREE' || form.orgScopeMode === 'EXACT'"
                          v-model="form.orgUnitIds"
                          :data="orgTree"
                          multiple
                          :check-strictly="form.orgScopeMode === 'TREE'"
                          filterable
                          clearable
                          show-checkbox
                          default-expand-all
                          collapse-tags
                          collapse-tags-tooltip
                          :placeholder="form.orgScopeMode === 'TREE'
                            ? '选择部门（只需勾选管辖根节点）'
                            : '选择部门（勾选上级联动下级，下级可单独取消）'"
                          style="width: 100%; margin-top: 8px"
                          :props="{ label: 'label', value: 'value', children: 'children' }"
                        />
                        <p v-if="form.orgScopeMode === 'TREE' || form.orgScopeMode === 'EXACT'" class="org-self-hint">
                          成员仅可查看所选部门的数据。选择「指定部门及全部下级」时，包含下级部门。
                        </p>
                        <p v-else class="org-self-hint">
                          按人员所属部门计算。人员调岗后，数据范围随所属部门变化。
                        </p>
                      </el-form-item>
                      <el-form-item label="漏洞类型">
                        <el-checkbox-group v-model="form.sourceTypeIds" class="source-type-group">
                          <el-checkbox
                            v-for="t in sourceTypes"
                            :key="t.id"
                            :value="t.id"
                          >{{ t.name }}</el-checkbox>
                        </el-checkbox-group>
                        <p class="org-self-hint">须与部门、项目、应用系统同时满足。</p>
                      </el-form-item>
                      <el-form-item label="项目">
                        <el-select
                          v-model="form.projectIds"
                          multiple
                          filterable
                          clearable
                          placeholder="选择项目"
                          style="width: 100%"
                        >
                          <el-option
                            v-for="p in projects"
                            :key="p.id"
                            :label="`${p.name} (${p.code})`"
                            :value="p.id"
                          />
                        </el-select>
                      </el-form-item>
                      <el-form-item label="应用系统">
                        <el-select
                          v-model="form.appSystemIds"
                          multiple
                          filterable
                          clearable
                          placeholder="选择应用系统"
                          style="width: 100%"
                        >
                          <el-option
                            v-for="s in appSystems"
                            :key="s.id"
                            :label="`${s.name} (${s.code})`"
                            :value="s.id"
                          />
                        </el-select>
                        <p class="org-self-hint">选择后，其下系统模块一并纳入。</p>
                      </el-form-item>
                      <el-form-item label="系统模块">
                        <el-select
                          v-model="form.appSubsystemIds"
                          multiple
                          filterable
                          clearable
                          placeholder="选择系统模块"
                          style="width: 100%"
                        >
                          <el-option
                            v-for="s in appSubsystems"
                            :key="s.id"
                            :label="`${s.name} (${s.code})`"
                            :value="s.id"
                          />
                        </el-select>
                      </el-form-item>
                    </el-form>
                  </div>
                </div>
                <div class="hint-box">
                  <div class="section-label">当前登录数据范围</div>
                  <pre class="scope-json">{{ currentScopeText }}</pre>
                  <p class="muted-note">部门、项目、应用系统、系统模块满足任一即可。漏洞类型须同时满足。选择「本人部门」时，人员调岗后数据范围随所属部门变化。</p>
                </div>
              </div>
            </el-tab-pane>

            <el-tab-pane label="成员" name="members">
              <div class="members-toolbar">
                <span class="muted">当前角色共 <strong>{{ form.memberIds.length }}</strong> 人</span>
                <el-button type="primary" @click="memberPickerVisible = true">+ 添加成员</el-button>
              </div>
              <el-table :data="memberRows" stripe size="small">
                <el-table-column label="人员" min-width="200">
                  <template #default="{ row }">{{ formatUserLabel(row) }}</template>
                </el-table-column>
                <el-table-column label="部门" min-width="140">
                  <template #default="{ row }">{{ orgName(row.orgUnitId) }}</template>
                </el-table-column>
                <el-table-column label="其他角色" min-width="180">
                  <template #default="{ row }">
                    <template v-if="otherRoles(row).length">
                      <el-tag
                        v-for="name in otherRoles(row)"
                        :key="name"
                        size="small"
                        class="role-chip"
                      >{{ name }}</el-tag>
                    </template>
                    <span v-else class="muted">—</span>
                  </template>
                </el-table-column>
                <el-table-column label="操作" width="64" fixed="right">
                  <template #default="{ row }">
                    <RowOp tip="移除" :icon="Remove" type="danger" @click="removeMember(row.id)" />
                  </template>
                </el-table-column>
              </el-table>
            </el-tab-pane>
          </el-tabs>

          <div class="save-bar">
            <el-button v-if="can('system.roles.config')" type="primary" :loading="saving" @click="saveConfig">保存角色配置</el-button>
          </div>
        </el-card>

        <el-empty v-else description="请选择左侧角色" />
      </div>
    </div>

    <el-dialog v-model="roleFormVisible" :title="editingId ? '修改角色' : '自定义角色'" width="420px">
      <el-form label-width="80px">
        <el-form-item label="编码" required>
          <el-input
            v-model="roleForm.code"
            placeholder="如 LINE_SEC_OWNER"
            :disabled="!!editingId"
          />
        </el-form-item>
        <el-form-item label="名称" required>
          <el-input v-model="roleForm.name" placeholder="如 条线安全负责人" />
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="roleForm.description" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="roleFormVisible = false">取消</el-button>
        <el-button type="primary" :loading="roleFormSaving" @click="submitRoleForm">
          {{ editingId ? '保存' : '创建' }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="memberPickerVisible" title="添加成员" width="480px">
      <p class="muted-note">可多选；已拥有本角色的用户不会重复出现。</p>
      <el-checkbox-group v-model="pickedMemberIds" class="member-pick">
        <div v-for="u in candidateUsers" :key="u.id" class="check-line">
          <el-checkbox :value="u.id">
            {{ formatUserLabel(u) }}（{{ orgName(u.orgUnitId) }}）
          </el-checkbox>
        </div>
      </el-checkbox-group>
      <el-empty v-if="!candidateUsers.length" description="没有可添加的用户" :image-size="48" />
      <template #footer>
        <el-button @click="memberPickerVisible = false">取消</el-button>
        <el-button type="primary" @click="confirmAddMembers">添加</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox, type ElTree } from 'element-plus'
import { Delete, EditPen, Remove } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createRole,
  deleteRole,
  getRoleDetail,
  listMenuCatalog,
  listOrgUnits,
  listRoles,
  listUsers,
  saveRoleConfig,
  updateRole,
  type MenuItem,
  type OrgUnit,
  type Role,
  type RoleDetail,
  type SysUser,
} from '@/api/system'
import { listAppSubsystems, listAppSystems, listProjects, listSourceTypes, type AppSubsystem, type AppSystem, type ProjectAsset, type SourceType } from '@/api/asset'
import { useUserStore } from '@/stores/user'
import { usePermission } from '@/composables/usePermission'
import { formatUserLabel } from '@/utils/user'

const user = useUserStore()
const { can } = usePermission()
const roles = ref<Role[]>([])
const users = ref<SysUser[]>([])
const orgs = ref<OrgUnit[]>([])
const menuCatalog = ref<MenuItem[]>([])
const projects = ref<ProjectAsset[]>([])
const appSystems = ref<AppSystem[]>([])
const appSubsystems = ref<AppSubsystem[]>([])
const sourceTypes = ref<SourceType[]>([])
const menuTreeRef = ref<InstanceType<typeof ElTree>>()

const bootLoading = ref(false)
const saving = ref(false)
const selectedId = ref<number | null>(null)
const detail = ref<RoleDetail | null>(null)
const activeTab = ref('menu')

const DEFAULT_SOURCE_TYPE_CODES = ['SAST', 'IAST', 'SCA', 'PENTEST', 'DAST']

const form = reactive<{
  scopeMode: 'ALL' | 'LIMITED'
  orgScopeMode: 'SELF_TREE' | 'SELF' | 'TREE' | 'EXACT'
  projectIds: number[]
  appSystemIds: number[]
  appSubsystemIds: number[]
  orgUnitIds: number[]
  sourceTypeIds: number[]
  memberIds: number[]
}>({
  scopeMode: 'LIMITED',
  orgScopeMode: 'TREE',
  projectIds: [],
  appSystemIds: [],
  appSubsystemIds: [],
  orgUnitIds: [],
  sourceTypeIds: [],
  memberIds: [],
})

function defaultSourceTypeIds() {
  const preferred = sourceTypes.value
    .filter((t) => DEFAULT_SOURCE_TYPE_CODES.includes(t.code))
    .map((t) => t.id)
  return preferred.length ? preferred : sourceTypes.value.map((t) => t.id)
}

const roleFormVisible = ref(false)
const roleFormSaving = ref(false)
const editingId = ref<number | null>(null)
const roleForm = reactive({ code: '', name: '', description: '' })

const memberPickerVisible = ref(false)
const pickedMemberIds = ref<number[]>([])

const orgMap = computed(() => new Map(orgs.value.map((o) => [o.id, o])))
const roleMap = computed(() => new Map(roles.value.map((r) => [r.id, r])))
const userMap = computed(() => new Map(users.value.map((u) => [u.id, u])))

interface OrgTreeNode {
  value: number
  label: string
  children?: OrgTreeNode[]
}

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

const memberRows = computed(() =>
  form.memberIds.map((id) => userMap.value.get(id)).filter(Boolean) as SysUser[],
)

const candidateUsers = computed(() =>
  users.value.filter((u) => !form.memberIds.includes(u.id)),
)

const currentScopeText = computed(() =>
  JSON.stringify(user.me?.dataScope || {}, null, 2),
)

function orgName(id?: number) {
  if (!id) return '-'
  return orgMap.value.get(id)?.name || `部门#${id}`
}

function otherRoles(row: SysUser) {
  const ids = (row.roleIds || []).filter((id) => id !== selectedId.value)
  return ids.map((id) => roleMap.value.get(id)?.name || `角色#${id}`)
}

function collectCheckedMenus(): string[] {
  // check-strictly 模式：勾选即独立有效，页面与按钮互不影响；模块仅作分组不入库
  const checked = (menuTreeRef.value?.getCheckedKeys(false) || []) as string[]
  return [...new Set(checked)].filter((c) => !String(c).startsWith('mod.'))
}

/** 父→子单向级联：勾选/取消父节点时同步子孙；取消子节点不影响父（页面可独立于按钮勾选）。 */
function onMenuCheck(data: MenuItem, { checkedKeys }: { checkedKeys: Array<string | number> }) {
  const tree = menuTreeRef.value
  if (!tree || !data) return
  const checked = (checkedKeys || []).map(String).includes(String(data.code))
  const cascade = (node: MenuItem, val: boolean) => {
    for (const child of node.children || []) {
      tree.setChecked(child.code, val, false)
      cascade(child, val)
    }
  }
  cascade(data, checked)
}

async function applyMenuChecks(codes: string[]) {
  await nextTick()
  const tree = menuTreeRef.value
  if (!tree) return
  tree.setCheckedKeys([], false)
  // check-strictly：逐节点回显，页面/按钮组合可完整还原
  tree.setCheckedKeys(codes, false)
  // 模块节点不入库；其下有勾选子孙时补勾模块，保持视觉一致
  const codeSet = new Set(codes.map(String))
  const hasCheckedDescendant = (node: MenuItem): boolean =>
    (node.children || []).some((c) => codeSet.has(String(c.code)) || hasCheckedDescendant(c))
  for (const mod of menuCatalog.value) {
    if (hasCheckedDescendant(mod)) {
      tree.setChecked(mod.code, true, false)
    }
  }
}

async function loadBoot() {
  bootLoading.value = true
  try {
    const [r, u, o, m, p, s, ss, st] = await Promise.all([
      listRoles(),
      listUsers(),
      listOrgUnits(),
      listMenuCatalog(),
      listProjects(),
      listAppSystems(),
      listAppSubsystems(),
      listSourceTypes(),
    ])
    roles.value = r.data
    users.value = u.data
    orgs.value = o.data
    menuCatalog.value = m.data
    projects.value = p.data
    appSystems.value = s.data
    appSubsystems.value = ss.data
    sourceTypes.value = st.data
    if (!form.sourceTypeIds.length) {
      form.sourceTypeIds = defaultSourceTypeIds()
    }
    if (!user.me) await user.loadMe()
    if (!selectedId.value && roles.value.length) {
      await selectRole(roles.value[0].id)
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    bootLoading.value = false
  }
}

async function selectRole(id: number) {
  selectedId.value = id
  try {
    const { data } = await getRoleDetail(id)
    detail.value = data
    form.memberIds = [...data.memberIds]
    const hasAll = data.scopes.some((s) => s.scopeType === 'ALL')
    form.scopeMode = hasAll ? 'ALL' : 'LIMITED'
    form.projectIds = data.scopes.filter((s) => s.scopeType === 'PROJECT' && s.scopeId != null).map((s) => s.scopeId as number)
    form.appSystemIds = data.scopes.filter((s) => s.scopeType === 'APP_SYSTEM' && s.scopeId != null).map((s) => s.scopeId as number)
    form.appSubsystemIds = data.scopes.filter((s) => s.scopeType === 'APP_SUBSYSTEM' && s.scopeId != null).map((s) => s.scopeId as number)
    const loadedSourceTypes = data.scopes
      .filter((s) => s.scopeType === 'SOURCE_TYPE' && s.scopeId != null)
      .map((s) => s.scopeId as number)
    form.sourceTypeIds = loadedSourceTypes.length ? loadedSourceTypes : defaultSourceTypeIds()
    const hasSelfTree = data.scopes.some((s) => s.scopeType === 'ORG_SELF_TREE')
    const hasSelf = data.scopes.some((s) => s.scopeType === 'ORG_SELF')
    const orgTreeIds = data.scopes.filter((s) => s.scopeType === 'ORG_UNIT_TREE' && s.scopeId != null).map((s) => s.scopeId as number)
    const orgExactIds = data.scopes.filter((s) => s.scopeType === 'ORG_UNIT' && s.scopeId != null).map((s) => s.scopeId as number)
    if (hasSelfTree) {
      form.orgScopeMode = 'SELF_TREE'
      form.orgUnitIds = []
    } else if (hasSelf) {
      form.orgScopeMode = 'SELF'
      form.orgUnitIds = []
    } else if (orgTreeIds.length) {
      form.orgScopeMode = 'TREE'
      form.orgUnitIds = orgTreeIds
    } else {
      form.orgScopeMode = orgExactIds.length ? 'EXACT' : 'TREE'
      form.orgUnitIds = orgExactIds
    }
    await applyMenuChecks(data.menus)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function openCreateRole() {
  editingId.value = null
  Object.assign(roleForm, { code: '', name: '', description: '' })
  roleFormVisible.value = true
}

function openEditRole(r: Role) {
  if (!can('system.roles.edit')) {
    ElMessage.warning('无修改角色权限')
    return
  }
  editingId.value = r.id
  Object.assign(roleForm, {
    code: r.code,
    name: r.name,
    description: r.description || '',
  })
  roleFormVisible.value = true
}

async function submitRoleForm() {
  if (editingId.value) {
    if (!can('system.roles.edit')) {
      ElMessage.warning('无修改角色权限')
      return
    }
    if (!roleForm.name.trim()) {
      ElMessage.warning('请填写名称')
      return
    }
    roleFormSaving.value = true
    try {
      await updateRole(editingId.value, {
        name: roleForm.name,
        description: roleForm.description,
      })
    ElMessage.success('已保存')
      roleFormVisible.value = false
      const keepId = editingId.value
      await loadBoot()
      await selectRole(keepId)
    } catch (e) {
      ElMessage.error((e as Error).message)
    } finally {
      roleFormSaving.value = false
    }
    return
  }
  if (!can('system.roles.create')) {
    ElMessage.warning('无新建角色权限')
    return
  }
  if (!roleForm.code.trim() || !roleForm.name.trim()) {
    ElMessage.warning('请填写编码和名称')
    return
  }
  roleFormSaving.value = true
  try {
    const { data } = await createRole({
      code: roleForm.code,
      name: roleForm.name,
      description: roleForm.description,
    })
    ElMessage.success('已创建')
    roleFormVisible.value = false
    await loadBoot()
    await selectRole(data.id)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    roleFormSaving.value = false
  }
}

async function removeRole(r: Role) {
  if (!can('system.roles.delete')) {
    ElMessage.warning('无删除角色权限')
    return
  }
  if (r.code === 'PLATFORM_ADMIN') {
    ElMessage.warning('系统内置管理员角色不可删除')
    return
  }
  try {
    await ElMessageBox.confirm(
      `删除角色「${r.name}」？其成员绑定、菜单与数据权限将一并清除。`,
      '确认删除',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  try {
    await deleteRole(r.id)
    ElMessage.success('已删除')
    const wasSelected = selectedId.value === r.id
    await loadBoot()
    if (wasSelected) {
      selectedId.value = roles.value[0]?.id ?? null
      if (selectedId.value) await selectRole(selectedId.value)
      else detail.value = null
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function removeMember(userId: number) {
  form.memberIds = form.memberIds.filter((id) => id !== userId)
}

function confirmAddMembers() {
  const set = new Set(form.memberIds)
  for (const id of pickedMemberIds.value) set.add(id)
  form.memberIds = [...set]
  pickedMemberIds.value = []
  memberPickerVisible.value = false
}

function buildScopes() {
  if (form.scopeMode === 'ALL') {
    return [{ scopeType: 'ALL', scopeId: null }]
  }
  const scopes: Array<{ scopeType: string; scopeId: number | null }> = []
  if (form.orgScopeMode === 'SELF_TREE') {
    scopes.push({ scopeType: 'ORG_SELF_TREE', scopeId: null })
  } else if (form.orgScopeMode === 'SELF') {
    scopes.push({ scopeType: 'ORG_SELF', scopeId: null })
  } else {
    const orgType = form.orgScopeMode === 'TREE' ? 'ORG_UNIT_TREE' : 'ORG_UNIT'
    for (const id of form.orgUnitIds) scopes.push({ scopeType: orgType, scopeId: id })
  }
  for (const id of form.projectIds) scopes.push({ scopeType: 'PROJECT', scopeId: id })
  for (const id of form.appSystemIds) scopes.push({ scopeType: 'APP_SYSTEM', scopeId: id })
  for (const id of form.appSubsystemIds) scopes.push({ scopeType: 'APP_SUBSYSTEM', scopeId: id })
  for (const id of form.sourceTypeIds) scopes.push({ scopeType: 'SOURCE_TYPE', scopeId: id })
  return scopes
}

async function saveConfig() {
  if (!selectedId.value) return
  if (!can('system.roles.config')) {
    ElMessage.warning('无保存配置权限')
    return
  }
  if (form.scopeMode === 'LIMITED') {
    const scopes = buildScopes()
    if (!scopes.length) {
      ElMessage.warning('限定范围时请至少选择部门模式或项目/系统/系统模块')
      return
    }
    if (!form.sourceTypeIds.length) {
      ElMessage.warning('请至少勾选一种扫描工具类型')
      return
    }
    if (
      (form.orgScopeMode === 'TREE' || form.orgScopeMode === 'EXACT') &&
      !form.orgUnitIds.length &&
      !form.projectIds.length &&
      !form.appSystemIds.length &&
      !form.appSubsystemIds.length
    ) {
      ElMessage.warning('请勾选部门，或选择项目/系统/系统模块')
      return
    }
  }
  saving.value = true
  try {
    await saveRoleConfig(selectedId.value, {
      menus: collectCheckedMenus(),
      scopes: buildScopes(),
      memberIds: form.memberIds,
    })
    ElMessage.success('已保存')
    const { data: roleList } = await listRoles()
    roles.value = roleList
    const { data: userList } = await listUsers()
    users.value = userList
    await selectRole(selectedId.value)
    await user.loadMe()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(loadBoot)

watch(
  () => form.scopeMode,
  (mode) => {
    if (mode === 'LIMITED' && !form.sourceTypeIds.length) {
      form.sourceTypeIds = defaultSourceTypeIds()
    }
  },
)
</script>

<style scoped>
.role-layout {
  display: grid;
  grid-template-columns: 260px 1fr;
  gap: 12px;
  align-items: start;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.role-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 6px;
  cursor: pointer;
  margin-bottom: 4px;
}
.role-item-main {
  min-width: 0;
  flex: 1;
}
.role-item-actions {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 2px;
}
.role-item-actions :deep(.el-button) {
  padding: 4px;
  min-width: 24px;
  height: 24px;
}
.role-item-actions :deep(.el-icon) {
  font-size: 14px;
}
.role-item:hover {
  background: var(--nav-hover-bg);
}
.role-item.selected {
  background: var(--nav-active-bg);
  color: var(--nav-active);
  font-weight: 600;
}
.role-item-name {
  font-size: 14px;
}
.role-item-meta {
  font-size: 12px;
  color: #6b7280;
  font-weight: 400;
  margin-top: 2px;
}
.detail-title {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-bottom: 8px;
  font-size: 16px;
  font-weight: 600;
}
.tab-grid {
  display: grid;
  grid-template-columns: 1.2fr 0.8fr;
  gap: 16px;
}
.section-label {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 8px;
  color: var(--muted);
}
.check-line {
  margin-bottom: 4px;
}
.perm-tree {
  max-height: 520px;
  overflow: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px;
}
.tree-node {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.hint-box {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}
.hint-box p {
  margin: 0;
  font-size: 13px;
  color: var(--muted);
  line-height: 1.6;
}
.scope-mode {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  margin-bottom: 12px;
}
.org-scope-mode {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  margin-bottom: 4px;
}
.org-self-hint {
  margin: 8px 0 0;
  font-size: 13px;
  color: #6b7280;
  line-height: 1.5;
}
.source-type-group {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 12px;
}
.scope-dims {
  margin-top: 8px;
}
.scope-json {
  margin: 0 0 8px;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 220px;
  overflow: auto;
}
.members-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
}
.role-chip {
  margin-right: 4px;
}
.save-bar {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid #e5e7eb;
}
.muted,
.muted-note {
  color: #6b7280;
  font-size: 13px;
  font-weight: 400;
}
.member-pick {
  display: flex;
  flex-direction: column;
  max-height: 320px;
  overflow: auto;
}
@media (max-width: 960px) {
  .role-layout,
  .tab-grid {
    grid-template-columns: 1fr;
  }
}
</style>
