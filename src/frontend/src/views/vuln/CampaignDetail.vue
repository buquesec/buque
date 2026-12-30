<template>
  <div class="page" v-loading="loading">
    <div class="page-topbar">
      <div>
        <el-button link @click="router.push('/vulnerabilities/campaigns')">返回列表</el-button>
        <h1>{{ campaign?.name || '漏洞战役' }}</h1>
        <p v-if="campaign" class="sub">
          {{ (campaign.keys && campaign.keys.length > 1 ? campaign.keys.join('、') : `${groupLabel(campaign.groupType)} · ${campaign.groupKey}`) }}
          · 截止 {{ campaign.deadline }}
          · {{ campaign.openCount }} 未关 / {{ campaign.total }}
          <span v-if="campaign.overdueCount" class="overdue"> · 超期 {{ campaign.overdueCount }}</span>
        </p>
      </div>
      <div class="actions">
        <el-button
          v-if="isAdmin && campaign?.status === 'OPEN'"
          type="primary"
          @click="openAdd"
        >添加漏洞</el-button>
        <el-button
          v-if="campaign?.status === 'OPEN' && can('vuln.campaign.manage')"
          @click="onClose"
        >结束战役</el-button>
      </div>
    </div>
    <p v-if="note" class="desc">说明：{{ note }}</p>
    <div class="filters">
      <el-input
        v-model="keywordDraft"
        clearable
        placeholder="系统、模块、漏洞、处理人、工单"
        style="width: 280px"
        @keyup.enter="applySearch"
      />
      <el-select v-model="systemDraft" clearable placeholder="全部系统" style="width: 180px">
        <el-option v-for="name in systemOptions" :key="name" :label="name" :value="name" />
      </el-select>
      <el-button type="primary" @click="applySearch">查询</el-button>
    </div>
    <div v-for="group in pageGroups" :key="group.name" class="group">
      <button type="button" class="group-title" @click="toggleGroup(group.name)">
        <el-icon :size="14">
          <ArrowDown v-if="isExpanded(group.name)" />
          <ArrowRight v-else />
        </el-icon>
        <span>{{ group.name }}</span>
        <span class="count">{{ group.rows.length }}</span>
      </button>
      <template v-if="isExpanded(group.name)">
      <el-table :data="rowsOf(group)">
        <el-table-column prop="subsystemName" label="模块" min-width="140" show-overflow-tooltip />
        <el-table-column label="漏洞" min-width="220" show-overflow-tooltip>
          <template #default="{ row }">
            <el-button
              v-if="row.vulnerabilityId"
              link
              type="primary"
              @click="openVuln(row.vulnerabilityId)"
            >
              {{ row.title || '查看漏洞' }}
            </el-button>
            <span v-else>{{ row.title || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="assigneeName" label="处理人" width="140" show-overflow-tooltip />
        <el-table-column label="工单" width="170">
          <template #default="{ row }">
            <el-button v-if="row.workOrderId" link type="primary" @click="router.push(`/work-orders/${row.workOrderId}`)">
              {{ row.ticketNo || '查看' }}
            </el-button>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <span :class="{ overdue: row.overdue }">{{ statusLabel(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column v-if="isAdmin && campaign?.status === 'OPEN'" label="操作" width="64">
          <template #default="{ row }">
            <RowOp tip="移出" :icon="Remove" type="danger" @click="onRemove(row)" />
          </template>
        </el-table-column>
      </el-table>
      <div v-if="group.rows.length > rowSize" class="pager inner">
        <el-pagination
          background
          layout="total, prev, pager, next"
          :total="group.rows.length"
          :page-size="rowSize"
          :current-page="groupPage(group.name)"
          @current-change="(n: number) => setGroupPage(group.name, n)"
        />
      </div>
      </template>
    </div>
    <div v-if="groups.length > systemPageSize" class="pager">
      <span class="pager-label">系统</span>
      <el-pagination
        background
        layout="total, prev, pager, next"
        :total="groups.length"
        :page-size="systemPageSize"
        :current-page="page"
        @current-change="(n: number) => (page = n)"
      />
    </div>

    <el-dialog v-model="adding" title="添加漏洞" width="720px" destroy-on-close>
      <div class="filters">
        <el-input
          v-model="addKeyword"
          clearable
          placeholder="标题、CVE、漏洞编号"
          style="width: 280px"
          @keyup.enter="searchVulns"
        />
        <el-button type="primary" :loading="searching" @click="searchVulns">查询</el-button>
      </div>
      <el-table :data="candidates" v-loading="searching" @selection-change="onSelect">
        <el-table-column type="selection" width="48" />
        <el-table-column prop="vulnNo" label="编号" width="180" show-overflow-tooltip />
        <el-table-column prop="title" label="漏洞" min-width="220" show-overflow-tooltip />
        <el-table-column prop="cveId" label="CVE" width="150" show-overflow-tooltip />
      </el-table>
      <template #footer>
        <el-button @click="adding = false">取消</el-button>
        <el-button type="primary" :loading="addingSave" :disabled="!selectedIds.length" @click="onAdd">加入战役</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ArrowDown, ArrowRight, Remove } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'
import { listVulnerabilities, type Vulnerability } from '@/api/vuln'
import {
  addCampaignVulns,
  closeCampaign,
  getCampaign,
  removeCampaignVuln,
  type VulnCampaign,
  type VulnCampaignItem,
} from '@/api/campaign'

const route = useRoute()
const router = useRouter()
const { can } = usePermission()
const user = useUserStore()
const isAdmin = computed(() => user.roles.includes('PLATFORM_ADMIN'))
const loading = ref(false)
const campaign = ref<VulnCampaign | null>(null)
const keywordDraft = ref('')
const keyword = ref('')
const systemDraft = ref('')
const systemFilter = ref('')
const page = ref(1)
const systemPageSize = 20
const rowSize = 20
const groupPages = ref<Record<string, number>>({})
const collapsed = ref<Record<string, boolean>>({})
const adding = ref(false)
const addKeyword = ref('')
const searching = ref(false)
const addingSave = ref(false)
const candidates = ref<Vulnerability[]>([])
const selectedIds = ref<number[]>([])

const note = computed(() => {
  const text = campaign.value?.description?.trim()
  if (!text || text === campaign.value?.name?.trim()) return ''
  return text
})

const systemOptions = computed(() => {
  const names = new Set<string>()
  for (const item of campaign.value?.items || []) {
    if (item.appSystemName) names.add(item.appSystemName)
  }
  return [...names]
})

const filtered = computed(() => {
  const q = keyword.value.trim().toLowerCase()
  return (campaign.value?.items || []).filter((item) => {
    if (systemFilter.value && (item.appSystemName || '未归属系统') !== systemFilter.value) return false
    if (!q) return true
    const hay = [item.appSystemName, item.subsystemName, item.title, item.assigneeName, item.ticketNo]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(q)
  })
})

const groups = computed(() => {
  const map = new Map<string, VulnCampaignItem[]>()
  for (const item of filtered.value) {
    const name = item.appSystemName || '未归属系统'
    const list = map.get(name) || []
    list.push(item)
    map.set(name, list)
  }
  return [...map.entries()].map(([name, rows]) => ({ name, rows }))
})

const pageGroups = computed(() => {
  const start = (page.value - 1) * systemPageSize
  return groups.value.slice(start, start + systemPageSize)
})

function applySearch() {
  keyword.value = keywordDraft.value.trim()
  systemFilter.value = systemDraft.value
  page.value = 1
  groupPages.value = {}
}

function openAdd() {
  addKeyword.value = ''
  candidates.value = []
  selectedIds.value = []
  adding.value = true
}

async function searchVulns() {
  searching.value = true
  try {
    const { data } = await listVulnerabilities({ keyword: addKeyword.value.trim(), page: 0, size: 20 })
    candidates.value = data.content || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    searching.value = false
  }
}

function onSelect(rows: Vulnerability[]) {
  selectedIds.value = rows.map((row) => row.id)
}

async function onAdd() {
  addingSave.value = true
  try {
    const { data } = await addCampaignVulns(Number(route.params.id), selectedIds.value)
    ElMessage.success(`已加入 ${data.added || selectedIds.value.length} 条`)
    adding.value = false
    campaign.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    addingSave.value = false
  }
}

async function onRemove(row: VulnCampaignItem) {
  await ElMessageBox.confirm(`移出「${row.title || row.vulnerabilityId}」？工单仍保留。`, '移出战役', { type: 'warning' })
  try {
    const { data } = await removeCampaignVuln(Number(route.params.id), row.vulnerabilityId)
    ElMessage.success('已移出')
    campaign.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function isExpanded(name: string) {
  return !collapsed.value[name]
}

function toggleGroup(name: string) {
  collapsed.value = { ...collapsed.value, [name]: !collapsed.value[name] }
}

function groupPage(name: string) {
  return groupPages.value[name] || 1
}

function setGroupPage(name: string, n: number) {
  groupPages.value = { ...groupPages.value, [name]: n }
}

function rowsOf(group: { name: string; rows: VulnCampaignItem[] }) {
  const start = (groupPage(group.name) - 1) * rowSize
  return group.rows.slice(start, start + rowSize)
}

function openVuln(id: number) {
  const href = router.resolve({ name: 'vuln-detail', params: { id } }).href
  window.open(href, '_blank')
}

function groupLabel(type: string) {
  if (type === 'COMPONENT') return '组件'
  if (type === 'REG') return '监管编号'
  if (type === 'MIXED') return '多个编号'
  return type
}

function statusLabel(row: VulnCampaignItem) {
  if (row.overdue) return '超期未关'
  if (row.closed) return '已关闭'
  if (row.dispositionStatus === 'IN_PROGRESS') return '处置中'
  if (row.dispositionStatus === 'FIXED') return '已修复'
  return '未关闭'
}

async function load() {
  loading.value = true
  try {
    const { data } = await getCampaign(Number(route.params.id))
    campaign.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function onClose() {
  await ElMessageBox.confirm('结束后不再占用这些漏洞，已有工单保持不变。', '结束战役', { type: 'warning' })
  try {
    await closeCampaign(Number(route.params.id))
    ElMessage.success('已结束')
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(load)
</script>

<style scoped>
.page-topbar {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
}
.page-topbar .actions {
  display: flex;
  gap: 8px;
}
.page-topbar h1 {
  margin: 4px 0 0;
  font-size: 20px;
}
.sub {
  margin: 6px 0 0;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.desc {
  margin: 12px 0 0;
  line-height: 1.6;
  color: var(--el-text-color-secondary);
}
.filters {
  display: flex;
  gap: 8px;
  margin: 16px 0 4px;
}
.group {
  margin-top: 20px;
}
.group-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin: 0 0 8px;
  padding: 0;
  border: 0;
  background: transparent;
  color: inherit;
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
}
.count {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
  font-weight: 400;
}
.pager {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
}
.pager-label {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.pager.inner {
  margin-top: 8px;
}
.overdue {
  color: var(--el-color-danger);
  font-weight: 600;
}
</style>
