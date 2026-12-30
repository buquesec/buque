<template>
  <div class="page">
    <div class="page-topbar">
      <h1>漏洞白名单</h1>
      <div class="toolbar-actions">
        <el-button v-if="can('vuln.whitelist.manage')" type="primary" @click="openCreate">新建规则</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card filter-card" style="margin-bottom: 12px">
        <el-form inline @submit.prevent>
          <el-form-item label="关键词">
            <el-input v-model="filters.keyword" clearable placeholder="规则号/CVE/厂商编号/原因" @keyup.enter="search" />
          </el-form-item>
          <el-form-item label="状态">
            <el-select v-model="filters.status" clearable placeholder="全部" style="width: 120px">
              <el-option label="生效中" value="ACTIVE" />
              <el-option label="已过期" value="EXPIRED" />
              <el-option label="已撤销" value="REVOKED" />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="search">查询</el-button>
            <el-button @click="reset">重置</el-button>
          </el-form-item>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <el-table :data="rows" v-loading="loading" stripe border>
          <el-table-column prop="ruleNo" label="规则编号" min-width="150" show-overflow-tooltip />
          <el-table-column label="匹配" width="110">
            <template #default="{ row }">{{ matchTypeLabel(row.matchType) }}</template>
          </el-table-column>
          <el-table-column label="漏洞概要" min-width="240" show-overflow-tooltip>
            <template #default="{ row }">{{ vulnSummary(row) }}</template>
          </el-table-column>
          <el-table-column label="加白范围" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">{{ scopeLabel(row) }}</template>
          </el-table-column>
          <el-table-column label="到期时间" width="168">
            <template #default="{ row }">{{ row.expiresAt ? formatDateTime(row.expiresAt) : '永久' }}</template>
          </el-table-column>
          <el-table-column prop="reason" label="原因" min-width="140" show-overflow-tooltip />
          <el-table-column label="证明材料" width="90">
            <template #default="{ row }">
              <el-button v-if="row.attachmentCount" link type="primary" @click="openFiles(row)">{{ row.attachmentCount }}</el-button>
              <span v-else>0</span>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="90">
            <template #default="{ row }">{{ statusLabel(row.status) }}</template>
          </el-table-column>
          <el-table-column v-if="can('vuln.whitelist.manage')" label="操作" width="92" fixed="right">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp
                  :tip="row.status === 'ACTIVE' ? '修改' : '当前状态不能修改'"
                  :icon="EditPen"
                  :disabled="row.status !== 'ACTIVE'"
                  @click="openEdit(row)"
                />
                <RowOp
                  :tip="row.status === 'ACTIVE' ? '撤销' : '当前状态不能撤销'"
                  :icon="CircleClose"
                  type="danger"
                  :disabled="row.status !== 'ACTIVE'"
                  @click="onRevoke(row)"
                />
              </div>
            </template>
          </el-table-column>
        </el-table>
        <div class="pager">
          <el-pagination
            background
            layout="total, prev, pager, next"
            :total="total"
            :page-size="size"
            :current-page="page + 1"
            @current-change="(p: number) => { page = p - 1; load() }"
          />
        </div>
      </el-card>
    </div>

    <el-dialog v-model="createDlg" title="新建白名单规则" width="600px" destroy-on-close>
      <el-form label-width="110px">
        <el-form-item label="匹配方式" required>
          <el-select v-model="form.matchType" style="width: 100%" @change="onMatchTypeChange">
            <el-option label="单条漏洞" value="SINGLE_VULN" />
            <el-option label="CVE" value="CVE" />
            <el-option label="厂商编号" value="VENDOR_VULN_ID" />
          </el-select>
        </el-form-item>

        <el-form-item label="范围类型" required>
          <el-select v-model="form.scopeType" style="width: 100%" @change="onScopeTypeChange">
            <el-option label="应用系统" value="APP_SYSTEM" />
            <el-option label="系统模块" value="APP_SUBSYSTEM" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.scopeType === 'APP_SYSTEM'" label="应用系统" required>
          <el-select
            v-model="form.scopeAppSystemIds"
            multiple
            filterable
            collapse-tags
            collapse-tags-tooltip
            placeholder="可多选应用系统"
            style="width: 100%"
            @change="onScopeAssetChange"
          >
            <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <template v-else>
          <el-form-item label="应用系统">
            <el-select
              v-model="form.parentSystemId"
              filterable
              clearable
              placeholder="先选系统（筛选系统模块）"
              style="width: 100%"
              @change="onParentSystemChange"
            >
              <el-option v-for="s in systems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
          <el-form-item label="系统模块" required>
            <el-select
              v-model="form.scopeAppSubsystemIds"
              multiple
              filterable
              collapse-tags
              collapse-tags-tooltip
              placeholder="可多选系统模块"
              style="width: 100%"
              @change="onScopeAssetChange"
            >
              <el-option v-for="s in filteredSubsystems" :key="s.id" :label="s.name" :value="s.id" />
            </el-select>
          </el-form-item>
        </template>

        <template v-if="form.matchType === 'SINGLE_VULN'">
          <el-form-item label="选择漏洞" required>
            <el-select
              v-model="form.matchVulnerabilityIds"
              multiple
              filterable
              remote
              clearable
              collapse-tags
              collapse-tags-tooltip
              :remote-method="searchVulns"
              :loading="vulnSearchLoading"
              :disabled="!scopeReady"
              placeholder="输入标题 / 第三方编号 / CVE 搜索，可多选"
              style="width: 100%"
              @change="onVulnsSelected"
              @visible-change="(open: boolean) => open && scopeReady && searchVulns('')"
            >
              <el-option
                v-for="v in vulnSelectOptions"
                :key="v.id"
                :label="vulnOptionLabel(v)"
                :value="v.id"
              />
            </el-select>
            <p v-if="!scopeReady" class="field-hint">请先选范围</p>
          </el-form-item>
          <el-form-item v-if="selectedVulns.length" label="已选概要">
            <div class="vuln-preview-list">
              <div v-for="v in selectedVulns" :key="v.id" class="vuln-preview">
                <div><strong>#{{ v.id }}</strong> {{ v.title || '-' }}</div>
                <div class="vuln-preview-meta">
                  级别 {{ severityLabel(v.severityLevel) }}
                  · {{ dispositionLabel(v.dispositionStatus) }}
                  <template v-if="v.vendorVulnId"> · {{ v.vendorVulnId }}</template>
                  <template v-if="v.cveId"> · {{ v.cveId }}</template>
                </div>
              </div>
            </div>
          </el-form-item>
        </template>

        <el-form-item v-if="form.matchType === 'CVE'" label="CVE" required>
          <el-input v-model="form.matchCve" placeholder="CVE-xxxx-xxxxx" />
        </el-form-item>
        <el-form-item v-if="form.matchType === 'VENDOR_VULN_ID'" label="厂商编号" required>
          <el-input v-model="form.matchVendorVulnId" />
        </el-form-item>

        <el-form-item label="到期时间">
          <el-date-picker
            v-model="form.expiresAt"
            type="datetime"
            value-format="YYYY-MM-DD HH:mm:ss"
            placeholder="留空=永久（需权限）"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item label="原因" required>
          <el-input v-model="form.reason" type="textarea" :rows="3" />
        </el-form-item>
        <el-form-item label="证明材料">
          <input type="file" multiple @change="onCreateFiles" />
          <p class="field-hint">可不传。单个不超过 20MB。一次建出多条规则时，每条各存一份。</p>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitCreate">创建</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="editDlg" title="修改白名单规则" width="520px" destroy-on-close>
      <el-form v-if="editing" label-width="110px">
        <el-form-item label="规则编号">{{ editing.ruleNo }}</el-form-item>
        <el-form-item label="匹配">{{ matchTypeLabel(editing.matchType) }} · {{ vulnSummary(editing) }}</el-form-item>
        <el-form-item label="加白范围">{{ scopeLabel(editing) }}</el-form-item>
        <el-form-item label="到期时间">
          <el-date-picker
            v-model="editForm.expiresAt"
            type="datetime"
            value-format="YYYY-MM-DD HH:mm:ss"
            placeholder="留空=永久（需权限）"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item label="原因" required>
          <el-input v-model="editForm.reason" type="textarea" :rows="3" />
        </el-form-item>
        <el-form-item label="证明材料">
          <div v-for="file in editFiles" :key="file.id" class="attach-row">
            <el-button link type="primary" @click="downloadFile(editing.id, file)">{{ file.fileName }}</el-button>
            <el-button link type="danger" @click="removeFile(file)">删除</el-button>
          </div>
          <input type="file" @change="onEditFile" />
          <p class="field-hint">可不传。单个不超过 20MB。</p>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitEdit">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="filesDlg" title="证明材料" width="480px">
      <div v-for="file in viewFiles" :key="file.id" class="attach-row">
        <el-button link type="primary" @click="downloadFile(viewingId, file)">{{ file.fileName }}</el-button>
      </div>
      <p v-if="!viewFiles.length" class="field-hint">没有证明材料</p>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CircleClose, EditPen } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createWhitelist,
  deleteWhitelistAttachment,
  downloadWhitelistAttachment,
  getWhitelist,
  listWhitelist,
  revokeWhitelist,
  updateWhitelist,
  uploadWhitelistAttachment,
  type WhitelistAttachment,
  type VulnWhitelistRule,
} from '@/api/whitelist'
import { getVulnerability, listVulnerabilities, type Vulnerability } from '@/api/vuln'
import { listAppSubsystems, listAppSystems, type AppSubsystem, type AppSystem } from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'
import { severityLabel } from '@/utils/severity'

const { can } = usePermission()
const loading = ref(false)
const rows = ref<VulnWhitelistRule[]>([])
const total = ref(0)
const page = ref(0)
const size = 20
const filters = reactive({ keyword: '', status: 'ACTIVE' })
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const createDlg = ref(false)
const editDlg = ref(false)
const editing = ref<VulnWhitelistRule | null>(null)
const editForm = reactive({
  expiresAt: '' as string,
  reason: '',
})
const createFiles = ref<File[]>([])
const editFiles = ref<WhitelistAttachment[]>([])
const filesDlg = ref(false)
const viewFiles = ref<WhitelistAttachment[]>([])
const viewingId = ref(0)
const saving = ref(false)
const vulnOptions = ref<Vulnerability[]>([])
const vulnCache = ref<Record<number, Vulnerability>>({})
const vulnSearchLoading = ref(false)
const form = reactive({
  matchType: 'SINGLE_VULN',
  matchVulnerabilityIds: [] as number[],
  matchCve: '',
  matchVendorVulnId: '',
  scopeType: 'APP_SUBSYSTEM' as 'APP_SYSTEM' | 'APP_SUBSYSTEM',
  scopeAppSystemIds: [] as number[],
  scopeAppSubsystemIds: [] as number[],
  parentSystemId: undefined as number | undefined,
  expiresAt: '' as string,
  reason: '',
})

const filteredSubsystems = computed(() => {
  if (!form.parentSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === form.parentSystemId)
})

const scopeReady = computed(() => {
  if (form.scopeType === 'APP_SYSTEM') return form.scopeAppSystemIds.length > 0
  return form.scopeAppSubsystemIds.length > 0
})

const selectedVulns = computed(() =>
  form.matchVulnerabilityIds.map((id) => vulnCache.value[id]).filter(Boolean) as Vulnerability[],
)

const vulnSelectOptions = computed(() => {
  const map = new Map<number, Vulnerability>()
  for (const v of vulnOptions.value) map.set(v.id, v)
  for (const v of selectedVulns.value) map.set(v.id, v)
  return [...map.values()]
})

function matchTypeLabel(t?: string) {
  if (t === 'SINGLE_VULN') return '单条漏洞'
  if (t === 'CVE') return 'CVE'
  if (t === 'VENDOR_VULN_ID') return '厂商编号'
  return t || '-'
}

function statusLabel(s?: string) {
  if (s === 'ACTIVE') return '生效中'
  if (s === 'EXPIRED') return '已过期'
  if (s === 'REVOKED') return '已撤销'
  return s || '-'
}

function dispositionLabel(code?: string) {
  const map: Record<string, string> = {
    PENDING: '未处置',
    IN_PROGRESS: '处置中',
    FIXED: '已修复',
    CLOSED: '已关闭',
    FALSE_POSITIVE: '误报',
    ACCEPTED: '已接受',
  }
  return (code && map[code]) || code || '-'
}

function scopeLabel(row: VulnWhitelistRule) {
  const t =
    row.scopeType === 'APP_SYSTEM'
      ? '应用系统'
      : row.scopeType === 'APP_SUBSYSTEM'
        ? '系统模块'
        : row.scopeType || '范围'
  const name = row.scopeName || '-'
  if (row.matchType === 'SINGLE_VULN') return `单条 · ${t} · ${name}`
  return `${t} · ${name}`
}

function vulnSummary(row: VulnWhitelistRule) {
  if (row.matchType === 'SINGLE_VULN') {
    const v = row.matchVuln
    if (!v) return row.matchVulnerabilityId ? `漏洞#${row.matchVulnerabilityId}` : '-'
    const parts = [
      `#${v.id}`,
      v.title,
      v.vendorVulnId || v.cveId,
      v.severityLevel ? severityLabel(v.severityLevel) : '',
    ].filter(Boolean)
    return parts.join(' · ')
  }
  if (row.matchType === 'CVE') return row.matchCve || '-'
  if (row.matchType === 'VENDOR_VULN_ID') return row.matchVendorVulnId || '-'
  return row.title || '-'
}

function vulnOptionLabel(v: Vulnerability) {
  const bits = [
    `#${v.id}`,
    v.title || '',
    v.vendorVulnId || v.cveId || '',
    severityLabel(v.severityLevel),
  ].filter(Boolean)
  return bits.join(' · ')
}

async function loadAssets() {
  const [sys, sub] = await Promise.all([listAppSystems(), listAppSubsystems()])
  systems.value = sys.data || []
  subsystems.value = sub.data || []
}

async function load() {
  loading.value = true
  try {
    const { data } = await listWhitelist({
      page: page.value,
      size,
      keyword: filters.keyword || undefined,
      status: filters.status || undefined,
    })
    rows.value = data.content || []
    total.value = data.totalElements || 0
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function search() {
  page.value = 0
  load()
}

function reset() {
  filters.keyword = ''
  filters.status = 'ACTIVE'
  search()
}

function clearVulnSelection() {
  form.matchVulnerabilityIds = []
  vulnOptions.value = []
  vulnCache.value = {}
}

function onMatchTypeChange() {
  form.matchVulnerabilityIds = []
  form.matchCve = ''
  form.matchVendorVulnId = ''
  clearVulnSelection()
}

function onScopeTypeChange() {
  form.scopeAppSystemIds = []
  form.scopeAppSubsystemIds = []
  form.parentSystemId = undefined
  clearVulnSelection()
}

function onParentSystemChange() {
  form.scopeAppSubsystemIds = []
  clearVulnSelection()
}

function onScopeAssetChange() {
  clearVulnSelection()
  if (form.matchType === 'SINGLE_VULN' && scopeReady.value) {
    searchVulns('')
  }
}

function rememberVulns(list: Vulnerability[]) {
  const next = { ...vulnCache.value }
  for (const v of list) next[v.id] = v
  vulnCache.value = next
}

async function searchVulns(query: string) {
  if (!scopeReady.value) {
    vulnOptions.value = []
    return
  }
  vulnSearchLoading.value = true
  try {
    const kw = query?.trim() || undefined
    const reqs =
      form.scopeType === 'APP_SYSTEM'
        ? form.scopeAppSystemIds.map((appSystemId) =>
            listVulnerabilities({
              page: 0,
              size: 30,
              keyword: kw,
              appSystemId,
              excludeTrackExempted: false,
            }),
          )
        : form.scopeAppSubsystemIds.map((appSubsystemId) =>
            listVulnerabilities({
              page: 0,
              size: 30,
              keyword: kw,
              appSubsystemId,
              excludeTrackExempted: false,
            }),
          )
    const results = await Promise.all(reqs)
    const map = new Map<number, Vulnerability>()
    for (const res of results) {
      for (const v of res.data.content || []) map.set(v.id, v)
    }
    const list = [...map.values()]
    vulnOptions.value = list
    rememberVulns(list)
  } catch (e) {
    vulnOptions.value = []
    ElMessage.error((e as Error).message)
  } finally {
    vulnSearchLoading.value = false
  }
}

function onVulnsSelected(ids: number[]) {
  const missing = (ids || []).filter((id) => !vulnCache.value[id])
  if (!missing.length) return
  Promise.all(missing.map((id) => getVulnerability(id)))
    .then((resList) => rememberVulns(resList.map((r) => r.data)))
    .catch((e) => ElMessage.error((e as Error).message))
}

function openCreate() {
  form.matchType = 'SINGLE_VULN'
  form.matchVulnerabilityIds = []
  form.matchCve = ''
  form.matchVendorVulnId = ''
  form.scopeType = 'APP_SUBSYSTEM'
  form.scopeAppSystemIds = []
  form.scopeAppSubsystemIds = []
  form.parentSystemId = undefined
  form.expiresAt = ''
  form.reason = ''
  createFiles.value = []
  clearVulnSelection()
  createDlg.value = true
}

function onCreateFiles(ev: Event) {
  const input = ev.target as HTMLInputElement
  createFiles.value = input.files ? [...input.files] : []
}

function ruleIdsOf(data: VulnWhitelistRule) {
  if (data.items?.length) return data.items.map((item) => item.id)
  return data.id ? [data.id] : []
}

async function uploadToRules(ids: number[], files: File[]) {
  for (const ruleId of ids) {
    for (const file of files) {
      await uploadWhitelistAttachment(ruleId, file)
    }
  }
}

async function submitCreate() {
  if (!form.reason.trim()) {
    ElMessage.warning('请填写原因')
    return
  }
  const body: Record<string, unknown> = {
    matchType: form.matchType,
    reason: form.reason.trim(),
    expiresAt: form.expiresAt || null,
    scopeType: form.scopeType,
  }

  if (form.scopeType === 'APP_SYSTEM') {
    if (!form.scopeAppSystemIds.length) {
      ElMessage.warning('请至少选择一个应用系统')
      return
    }
    body.scopeAppSystemIds = form.scopeAppSystemIds
  } else if (!form.scopeAppSubsystemIds.length) {
    ElMessage.warning('请至少选择一个系统模块')
    return
  } else {
    body.scopeAppSubsystemIds = form.scopeAppSubsystemIds
  }

  if (form.matchType === 'SINGLE_VULN') {
    if (!form.matchVulnerabilityIds.length) {
      ElMessage.warning('请至少选择一个漏洞')
      return
    }
    body.matchVulnerabilityIds = form.matchVulnerabilityIds
  } else if (form.matchType === 'CVE') {
    if (!form.matchCve.trim()) {
      ElMessage.warning('请填写 CVE')
      return
    }
    body.matchCve = form.matchCve.trim()
  } else if (form.matchType === 'VENDOR_VULN_ID') {
    if (!form.matchVendorVulnId.trim()) {
      ElMessage.warning('请填写厂商编号')
      return
    }
    body.matchVendorVulnId = form.matchVendorVulnId.trim()
  }

  saving.value = true
  try {
    const { data } = await createWhitelist(body)
    const n = data.created || 1
    const ids = ruleIdsOf(data)
    if (createFiles.value.length && ids.length) {
      try {
        await uploadToRules(ids, createFiles.value)
      } catch (err) {
        ElMessage.warning(`规则已创建。证明材料没传上：${(err as Error).message}。可在修改里补传。`)
        createDlg.value = false
        load()
        return
      }
    }
    ElMessage.success(n > 1 ? `已创建 ${n} 条规则` : '已创建')
    createDlg.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function openEdit(row: VulnWhitelistRule) {
  editing.value = row
  editForm.expiresAt = row.expiresAt ? formatDateTime(row.expiresAt) : ''
  editForm.reason = row.reason || ''
  editFiles.value = row.attachments || []
  editDlg.value = true
  try {
    const { data } = await getWhitelist(row.id)
    editing.value = data
    editFiles.value = data.attachments || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function onEditFile(ev: Event) {
  if (!editing.value) return
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    await uploadWhitelistAttachment(editing.value.id, file)
    const { data } = await getWhitelist(editing.value.id)
    editFiles.value = data.attachments || []
    ElMessage.success('已上传')
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openFiles(row: VulnWhitelistRule) {
  viewingId.value = row.id
  viewFiles.value = row.attachments || []
  filesDlg.value = true
  try {
    const { data } = await getWhitelist(row.id)
    viewFiles.value = data.attachments || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function downloadFile(ruleId: number, file: WhitelistAttachment) {
  try {
    await downloadWhitelistAttachment(ruleId, file)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function removeFile(file: WhitelistAttachment) {
  if (!editing.value) return
  try {
    await deleteWhitelistAttachment(editing.value.id, file.id)
    editFiles.value = editFiles.value.filter((item) => item.id !== file.id)
    ElMessage.success('已删除')
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function submitEdit() {
  if (!editing.value) return
  if (!editForm.reason.trim()) {
    ElMessage.warning('请填写原因')
    return
  }
  saving.value = true
  try {
    await updateWhitelist(editing.value.id, {
      expiresAt: editForm.expiresAt || null,
      reason: editForm.reason.trim(),
    })
    ElMessage.success('已保存')
    editDlg.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function onRevoke(row: VulnWhitelistRule) {
  await ElMessageBox.confirm(`撤销规则 ${row.ruleNo}？`, '撤销', { type: 'warning' })
  try {
    await revokeWhitelist(row.id)
    ElMessage.success('已撤销')
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(async () => {
  await loadAssets()
  await load()
})
</script>

<style scoped>
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.vuln-preview-list {
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 220px;
  overflow: auto;
}
.vuln-preview {
  width: 100%;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--el-fill-color-light);
  font-size: 13px;
  line-height: 1.5;
}
.vuln-preview-meta {
  margin-top: 4px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.attach-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.field-hint {
  margin: 6px 0 0;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
</style>
