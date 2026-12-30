<template>
  <div class="page">
    <div class="page-topbar">
      <h1>报告中心</h1>
      <div class="toolbar-actions">
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card filter-card">
        <el-form class="filter-form" @submit.prevent>
          <el-form-item label="类型">
            <el-select v-model="filters.reportType" clearable placeholder="全部" class="ctl-type">
              <el-option label="漏洞报告" value="VULN_LIST" />
              <el-option label="整改清单" value="WORK_ORDER" />
              <el-option label="扫描报告" value="SCAN_TASK" />
              <el-option label="监管报告" value="REGULATORY" />
              <el-option label="风险排查" value="RISK" />
            </el-select>
          </el-form-item>
          <el-form-item label="关键词">
            <el-input v-model="filters.keyword" clearable placeholder="标题 / 报告号" class="ctl-kw" />
          </el-form-item>
          <el-form-item label="生成人">
            <el-select
              v-model="filters.createdBy"
              clearable
              filterable
              placeholder="全部"
              class="ctl-user"
            >
              <el-option
                v-for="u in users"
                :key="u.id"
                :label="u.label || formatUserLabel(u)"
                :value="u.id"
              />
            </el-select>
          </el-form-item>
          <el-form-item label="生成时间">
            <el-date-picker
              v-model="filters.createdRange"
              type="daterange"
              value-format="YYYY-MM-DD"
              range-separator="至"
              start-placeholder="开始"
              end-placeholder="结束"
              class="ctl-date"
            />
          </el-form-item>
          <el-form-item class="filter-actions">
            <el-button type="primary" @click="search">查询</el-button>
            <el-button @click="resetFilters">重置</el-button>
          </el-form-item>
        </el-form>
      </el-card>
      <el-card shadow="never" class="proto-card">
        <el-table :data="rows" v-loading="loading" stripe>
          <el-table-column prop="reportNo" label="报告号" min-width="160" show-overflow-tooltip />
          <el-table-column prop="title" label="标题" min-width="220" show-overflow-tooltip />
          <el-table-column label="类型" width="110">
            <template #default="{ row }">{{ row.reportTypeLabel || row.reportType }}</template>
          </el-table-column>
          <el-table-column prop="itemCount" label="条数" width="80" align="right" />
          <el-table-column prop="createdByName" label="生成人" width="120" show-overflow-tooltip />
          <el-table-column label="生成时间" width="170">
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
          <el-table-column label="来源" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <router-link
                v-if="sourceLink(row)"
                :to="sourceLink(row)!"
                class="source-link"
              >{{ sourceText(row) }}</router-link>
              <span v-else>{{ sourceText(row) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="64" fixed="right">
            <template #default="{ row }">
              <RowOp tip="下载" :icon="Download" :loading="downloadingId === row.id" @click="download(row)" />
            </template>
          </el-table-column>
        </el-table>
        <p v-if="!loading && !rows.length" class="hint">暂无报告</p>
        <div style="margin-top: 12px; display: flex; justify-content: flex-end">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next, jumper"
            :total="total"
            :page-size="size"
            :page-sizes="[10, 20, 50, 100]"
            :current-page="page + 1"
            @current-change="onPage"
            @size-change="onSize"
          />
        </div>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Download } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import { downloadExportReport, listExportReports, type ExportReport } from '@/api/report'
import { listUsers, type SysUser } from '@/api/system'
import { formatDateTime } from '@/utils/datetime'
import { formatUserLabel } from '@/utils/user'

const rows = ref<ExportReport[]>([])
const users = ref<SysUser[]>([])
const total = ref(0)
const page = ref(0)
const size = ref(20)
const loading = ref(false)
const downloadingId = ref<number | null>(null)
const filters = reactive({
  reportType: '' as string,
  keyword: '',
  createdBy: undefined as number | undefined,
  createdRange: null as [string, string] | null,
})

function sourceModeLabel(mode?: string) {
  if (mode === 'SELECTION') return '勾选导出'
  if (mode === 'FILTER') return '筛选导出'
  if (mode === 'SCAN_TASK') return '扫描任务'
  if (mode === 'WORK_ORDER') return '整改清单'
  return mode || '-'
}

function sourceText(row: ExportReport) {
  if (row.reportType === 'SCAN_TASK') {
    if (row.sourceRef) return `任务：${row.sourceRef}`
    if (row.sourceId) return `任务 #${row.sourceId}`
    return '扫描任务'
  }
  if (row.reportType === 'WORK_ORDER') {
    if (row.sourceRef) return `工单：${row.sourceRef}`
    if (row.sourceId) return `工单 #${row.sourceId}`
    return '整改清单'
  }
  if (row.reportType === 'REGULATORY') {
    return row.sourceRef || '监管漏洞'
  }
  return sourceModeLabel(row.sourceMode)
}

function sourceLink(row: ExportReport): RouteLocationRaw | null {
  if (row.reportType === 'SCAN_TASK' && row.sourceId) {
    return { path: '/discovery/tasks', query: { taskId: String(row.sourceId) } }
  }
  if (row.reportType === 'WORK_ORDER' && row.sourceId) {
    return `/work-orders/${row.sourceId}`
  }
  if (row.reportType === 'REGULATORY') {
    return '/vulnerabilities/regulatory'
  }
  return null
}

async function load() {
  loading.value = true
  try {
    const { data } = await listExportReports({
      reportType: filters.reportType || undefined,
      keyword: filters.keyword || undefined,
      createdBy: filters.createdBy,
      createdFrom: filters.createdRange?.[0],
      createdTo: filters.createdRange?.[1],
      page: page.value,
      size: size.value,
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

function resetFilters() {
  filters.reportType = ''
  filters.keyword = ''
  filters.createdBy = undefined
  filters.createdRange = null
  search()
}

function onPage(p: number) {
  page.value = p - 1
  load()
}

function onSize(s: number) {
  size.value = s
  page.value = 0
  load()
}

async function download(row: ExportReport) {
  downloadingId.value = row.id
  try {
    await downloadExportReport(row.id, row.downloadName)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    downloadingId.value = null
  }
}

onMounted(async () => {
  try {
    const { data } = await listUsers()
    users.value = data || []
  } catch {
    users.value = []
  }
  await load()
})
</script>

<style scoped>
.filter-card {
  margin-bottom: 12px;
}
.filter-card :deep(.el-card__body) {
  padding: 10px 16px;
}
.filter-form {
  margin: 0;
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  gap: 8px 12px;
}
.filter-form :deep(.el-form-item) {
  margin: 0;
  flex-shrink: 0;
}
.filter-form :deep(.el-form-item__label) {
  padding-right: 6px;
  height: 32px;
  line-height: 32px;
}
.filter-form :deep(.el-form-item__content) {
  line-height: 32px;
}
.filter-actions {
  margin-left: auto;
}
.filter-actions :deep(.el-form-item__content) {
  flex-wrap: nowrap;
  gap: 8px;
}
.ctl-type {
  width: 120px;
}
.ctl-kw {
  width: 168px;
}
.ctl-user {
  width: 148px;
}
.ctl-date {
  width: 228px;
}
.hint {
  margin: 16px 0 0;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.source-link {
  color: var(--el-color-primary);
  text-decoration: none;
}
.source-link:hover {
  text-decoration: underline;
}
</style>
