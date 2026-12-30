<template>
  <div class="page">
    <div class="page-topbar">
      <div class="title-with-back">
        <el-button class="back-btn" link type="primary" @click="backToAsset">
          <span class="back-arrow">←</span> 返回资产库
        </el-button>
        <h1>漏洞画像</h1>
      </div>
      <div class="toolbar-actions">
        <el-radio-group v-model="granularity" size="small" @change="load">
          <el-radio-button value="DAY">日</el-radio-button>
          <el-radio-button value="WEEK">周</el-radio-button>
          <el-radio-button value="MONTH">月</el-radio-button>
          <el-radio-button value="QUARTER">季度</el-radio-button>
        </el-radio-group>
      </div>
    </div>

    <div class="page-body">
        <el-card shadow="never" class="proto-card" style="margin-bottom: 16px">
          <el-alert
            v-if="overview && (overview.vulnStats?.total ?? 0) === 0 && scopeType === 'PROJECT'"
            type="info"
            :closable="false"
            show-icon
            title="当前范围暂无漏洞"
            style="margin-bottom: 12px"
          />
          <el-alert
            v-else-if="overview && (overview.vulnStats?.total ?? 0) === 0"
            type="info"
            :closable="false"
            show-icon
            title="当前范围暂无漏洞"
            style="margin-bottom: 12px"
          />
          <div v-if="fromAsset" class="scope-banner">
            <span class="scope-label">当前范围</span>
            <span class="scope-value">{{ scopeTypeLabel }} · {{ currentScopeLabel }}</span>
          </div>
          <el-form v-else inline>
          <el-form-item label="范围类型">
            <el-select v-model="scopeType" style="width: 160px" @change="onScopeTypeChange">
              <el-option label="应用系统" value="APP_SYSTEM" />
              <el-option label="系统模块" value="APP_SUBSYSTEM" />
              <el-option label="项目资产" value="PROJECT" />
            </el-select>
          </el-form-item>
          <el-form-item :label="scopeNameLabel">
            <el-select
              v-model="scopeId"
              filterable
              style="width: 260px"
              :placeholder="`请选择${scopeNameLabel}`"
            >
              <el-option
                v-for="opt in scopeOptions"
                :key="opt.id"
                :label="opt.label"
                :value="opt.id"
              />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button v-if="can('profile.security.query')" type="primary" :loading="loading" @click="load">查询</el-button>
          </el-form-item>
        </el-form>
      </el-card>

      <template v-if="overview">
        <h3 style="margin: 0 0 12px">{{ overview.title }}</h3>
        <div class="stat-row profile-stat-row">
          <div class="stat-card" v-for="item in statCards" :key="item.key">
            <div class="label">{{ item.label }}</div>
            <div class="value">{{ item.value }}</div>
          </div>
        </div>

        <el-card
          v-if="showProjectDistribution"
          shadow="never"
          class="proto-card dist-card"
          style="margin-bottom: 16px"
        >
          <template #header>
            <span>各应用系统漏洞分布</span>
          </template>
          <div v-if="shareRows.length" class="dist-layout">
            <div class="dist-chart-wrap">
              <div ref="chartShare" class="dist-chart" />
            </div>
            <div class="dist-table-wrap">
              <el-table
                :data="shareRows"
                stripe
                row-key="rowKey"
                default-expand-all
                :tree-props="{ children: 'children', hasChildren: 'hasChildren' }"
              >
                <el-table-column prop="name" label="应用系统 / 系统模块" min-width="200" show-overflow-tooltip>
                  <template #default="{ row }">
                    <span :class="{ 'dist-child-name': row.type === 'APP_SUBSYSTEM' }">{{ row.name }}</span>
                  </template>
                </el-table-column>
                <el-table-column prop="code" label="编码" width="130" show-overflow-tooltip>
                  <template #default="{ row }">{{ row.code || '—' }}</template>
                </el-table-column>
                <el-table-column prop="count" label="漏洞数" width="90" />
                <el-table-column prop="pending" label="待处置" width="90" />
                <el-table-column prop="high" label="高危+" width="90" />
                <el-table-column prop="percent" label="占比" width="90">
                  <template #default="{ row }">{{ row.percent }}%</template>
                </el-table-column>
              </el-table>
            </div>
          </div>
          <el-empty v-else description="本项目暂无已绑定项目的漏洞分布数据" :image-size="72" />
        </el-card>

        <div class="sec-profile-trends-title">漏洞趋势</div>
        <div class="chart-grid">
          <div class="chart-card">
            <div class="card-h">总漏洞发展趋势</div>
            <div ref="chartTotal" class="chart-box" />
          </div>
          <div class="chart-card">
            <div class="card-h">新增漏洞趋势</div>
            <div ref="chartNew" class="chart-box" />
          </div>
          <div class="chart-card">
            <div class="card-h">待处置漏洞趋势</div>
            <div ref="chartPending" class="chart-box" />
          </div>
          <div class="chart-card">
            <div class="card-h">基线数量趋势</div>
            <div ref="chartBaseline" class="chart-box" />
          </div>
        </div>

        <el-card shadow="never" class="proto-card">
          <template #header>待处置漏洞</template>
          <el-form class="pending-filter" inline @submit.prevent>
            <el-form-item label="关键词">
              <el-input
                v-model="pendingFilters.keyword"
                clearable
                placeholder="标题 / 第三方编号"
                style="width: 220px"
                @keyup.enter="searchPending"
              />
            </el-form-item>
            <el-form-item label="级别">
              <el-select
                v-model="pendingFilters.severity"
                clearable
                placeholder="全部"
                style="width: 140px"
              >
                <el-option
                  v-for="o in severityOptions"
                  :key="o.value"
                  :label="o.label"
                  :value="o.value"
                />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="pendingLoading" @click="searchPending">查询</el-button>
              <el-button @click="resetPendingFilters">重置</el-button>
            </el-form-item>
          </el-form>
          <el-table v-loading="pendingLoading" :data="pending" stripe>
            <el-table-column prop="id" label="ID" width="80" />
            <el-table-column prop="title" label="标题" min-width="260" show-overflow-tooltip>
              <template #default="{ row }">
                <el-button link type="primary" @click="openVulnDetail(row.id)">{{ row.title }}</el-button>
              </template>
            </el-table-column>
            <el-table-column prop="severityLevel" label="级别" width="100">
              <template #default="{ row }">
                <el-tag :type="severityTagType(row.severityLevel)" size="small">
                  {{ severityLabel(row.severityLevel) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="dispositionStatus" label="状态" width="110">
              <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
            </el-table-column>
          </el-table>
          <div class="pending-pager">
            <el-pagination
              background
              layout="total, sizes, prev, pager, next"
              :total="pendingTotal"
              :page-size="pendingSize"
              :page-sizes="[10, 20, 50]"
              :current-page="pendingPage + 1"
              @current-change="onPendingPage"
              @size-change="onPendingSize"
            />
          </div>
        </el-card>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { chartPalette } from '@/utils/theme'
import * as echarts from 'echarts'
import {
  getPendingVulns,
  getProfileOverview,
  getProfileTrends,
  type ProfileOverview,
  type ProfileShareChild,
  type ProfileShareItem,
  type ProfileTrends,
} from '@/api/profile'
import type { Vulnerability } from '@/api/vuln'
import { listAppSubsystems, listAppSystems, listProjects } from '@/api/asset'
import { usePermission } from '@/composables/usePermission'
import { SEVERITY_OPTIONS, severityLabel, severityTagType } from '@/utils/severity'

const { can } = usePermission()

const route = useRoute()
const router = useRouter()
const scopeType = ref((route.query.scopeType as string) || 'APP_SYSTEM')
const scopeId = ref<number | undefined>(route.query.scopeId ? Number(route.query.scopeId) : undefined)
const granularity = ref('DAY')
const loading = ref(false)
const overview = ref<ProfileOverview | null>(null)
const trends = ref<ProfileTrends | null>(null)
const pending = ref<Vulnerability[]>([])
const pendingLoading = ref(false)
const pendingPage = ref(0)
const pendingSize = ref(20)
const pendingTotal = ref(0)
const pendingFilters = ref({ keyword: '', severity: '' })
const severityOptions = SEVERITY_OPTIONS
const projects = ref<Array<{ id: number; name: string; code: string }>>([])
const systems = ref<Array<{ id: number; name: string; code: string }>>([])
const subsystems = ref<Array<{ id: number; name: string; code: string; appSystemId: number }>>([])

const dispositionMap: Record<string, string> = {
  PENDING: '未处置',
  IN_PROGRESS: '处置中',
  FIXED: '已修复',
  CLOSED: '已关闭',
  FALSE_POSITIVE: '误报',
  ACCEPTED: '风险接受',
}

function dispositionLabel(code?: string | null) {
  if (!code) return '-'
  return dispositionMap[code] || code
}

function openVulnDetail(id: number) {
  router.push(`/vulnerabilities/${id}`)
}

const scopeNameLabel = computed(() => {
  if (scopeType.value === 'PROJECT') return '项目名称'
  if (scopeType.value === 'APP_SUBSYSTEM') return '系统模块名称'
  return '应用名称'
})

const fromAsset = computed(() => !!(route.query.scopeType && route.query.scopeId))

const scopeTypeLabel = computed(() => {
  if (scopeType.value === 'PROJECT') return '项目资产'
  if (scopeType.value === 'APP_SUBSYSTEM') return '系统模块'
  return '应用系统'
})

const scopeOptions = computed(() => {
  if (scopeType.value === 'PROJECT') {
    return projects.value.map((p) => ({ id: p.id, label: `${p.name}（${p.code}）` }))
  }
  if (scopeType.value === 'APP_SUBSYSTEM') {
    return subsystems.value.map((s) => {
      const sys = systems.value.find((x) => x.id === s.appSystemId)
      return { id: s.id, label: `${s.name}（${sys?.name || s.code}）` }
    })
  }
  return systems.value.map((s) => ({ id: s.id, label: `${s.name}（${s.code}）` }))
})

const currentScopeLabel = computed(() => {
  const opt = scopeOptions.value.find((o) => o.id === scopeId.value)
  return opt?.label || (scopeId.value != null ? `#${scopeId.value}` : '—')
})

function onScopeTypeChange() {
  scopeId.value = scopeOptions.value[0]?.id
}

function backToAsset() {
  const t = String(route.query.scopeType || scopeType.value || '')
  if (t === 'APP_SYSTEM') {
    router.push('/assets/app-systems')
    return
  }
  if (t === 'APP_SUBSYSTEM') {
    router.push('/assets/app-subsystems')
    return
  }
  router.push('/assets/projects')
}

const chartNew = ref<HTMLDivElement>()
const chartTotal = ref<HTMLDivElement>()
const chartPending = ref<HTMLDivElement>()
const chartBaseline = ref<HTMLDivElement>()
const chartShare = ref<HTMLDivElement>()
const charts: echarts.ECharts[] = []
let shareChart: echarts.ECharts | null = null

const showProjectDistribution = computed(() => scopeType.value === 'PROJECT')

const shareRows = computed(() => {
  const list = overview.value?.share || []
  return list.map((item, idx) => {
    const parentKey = `${item.type || 'SYS'}-${item.id ?? 'x'}-${idx}`
    const children = (item.children || []).map((c, cIdx) => ({
      ...c,
      rowKey: `${parentKey}-sub-${c.id ?? cIdx}`,
      type: c.type || 'APP_SUBSYSTEM',
    }))
    return {
      ...item,
      rowKey: parentKey,
      children: children.length ? children : undefined,
    }
  }) as Array<ProfileShareItem & { rowKey: string; children?: Array<ProfileShareChild & { rowKey: string }> }>
})

const statCards = computed(() => {
  const s = overview.value?.vulnStats || {}
  return [
    { key: 'total', label: '总漏洞', value: s.total ?? 0 },
    { key: 'pending', label: '待处置', value: s.pending ?? 0 },
    { key: 'high', label: '高危', value: s.high ?? 0 },
    { key: 'medium', label: '中危', value: s.medium ?? 0 },
    { key: 'newCount', label: '近期新增', value: s.newCount ?? 0 },
    { key: 'baseline', label: '基线', value: s.baseline ?? 0 },
  ]
})

function lineOption(title: string, labels: string[], data: number[], color: string) {
  const palette = chartPalette()
  return {
    color: [color],
    tooltip: { trigger: 'axis' },
    grid: { left: 36, right: 16, top: 24, bottom: 28 },
    xAxis: {
      type: 'category',
      data: labels,
      boundaryGap: false,
      axisLabel: { color: palette.text, fontSize: 10, hideOverlap: true },
      axisLine: { lineStyle: { color: palette.line } },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      axisLabel: { color: palette.text, fontSize: 10 },
      splitLine: { lineStyle: { color: palette.line } },
    },
    series: [
      {
        name: title,
        type: 'line',
        smooth: true,
        showSymbol: labels.length <= 20,
        symbolSize: 6,
        areaStyle: { opacity: 0.12 },
        data,
      },
    ],
  }
}

function disposeCharts() {
  while (charts.length) {
    charts.pop()?.dispose()
  }
  shareChart?.dispose()
  shareChart = null
}

function renderShareChart() {
  shareChart?.dispose()
  shareChart = null
  if (!showProjectDistribution.value || !chartShare.value) return
  const data = shareRows.value
    .filter((r) => Number(r.count) > 0)
    .map((r) => ({ name: r.name, value: Number(r.count) || 0 }))
  if (!data.length) return
  shareChart = echarts.init(chartShare.value)
  const palette = chartPalette()
  shareChart.setOption({
    tooltip: {
      trigger: 'item',
      confine: true,
      appendTo: 'body',
      formatter: '{b}<br/>{c}（{d}%）',
      backgroundColor: palette.tooltipBg,
      borderColor: palette.line,
      borderWidth: 1,
      textStyle: { color: palette.tooltipText, fontSize: 12 },
      extraCssText: 'z-index: 20; pointer-events: none; box-shadow: none;',
    },
    // 右侧已有分布表，图内不再放图例，避免与表格/提示框叠盖
    legend: { show: false },
    series: [
      {
        type: 'pie',
        radius: ['42%', '68%'],
        center: ['50%', '50%'],
        avoidLabelOverlap: true,
        itemStyle: { borderRadius: 4, borderColor: 'transparent', borderWidth: 2 },
        label: { color: chartPalette().text, formatter: '{b}\n{d}%' },
        labelLine: { length: 10, length2: 8 },
        data,
      },
    ],
  })
}

function renderCharts() {
  disposeCharts()
  renderShareChart()
  if (!trends.value) return
  const labels = trends.value.labels
  const specs: Array<[HTMLDivElement | undefined, string, number[], string]> = [
    [chartTotal.value, '总量', trends.value.total, '#0969da'],
    [chartNew.value, '新增', trends.value.newVuln, '#cf222e'],
    [chartPending.value, '待处置', trends.value.pending, '#9a6700'],
    [chartBaseline.value, '基线', trends.value.baseline, '#1a7f37'],
  ]
  for (const [el, name, data, color] of specs) {
    if (!el) continue
    const chart = echarts.init(el)
    chart.setOption(lineOption(name, labels, data, color))
    charts.push(chart)
  }
}

async function loadPending() {
  if (!scopeId.value) return
  pendingLoading.value = true
  try {
    const p = await getPendingVulns(scopeType.value, scopeId.value, pendingPage.value, pendingSize.value, {
      keyword: pendingFilters.value.keyword.trim() || undefined,
      severity: pendingFilters.value.severity || undefined,
    })
    pending.value = p.data.content
    pendingTotal.value = p.data.totalElements
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    pendingLoading.value = false
  }
}

function searchPending() {
  pendingPage.value = 0
  loadPending()
}

function resetPendingFilters() {
  pendingFilters.value = { keyword: '', severity: '' }
  pendingPage.value = 0
  loadPending()
}

function onPendingPage(p: number) {
  pendingPage.value = Math.max(0, p - 1)
  loadPending()
}

function onPendingSize(s: number) {
  pendingSize.value = s
  pendingPage.value = 0
  loadPending()
}

async function load() {
  if (!scopeId.value) {
    ElMessage.warning(`请选择${scopeNameLabel.value}`)
    return
  }
  loading.value = true
  try {
    const [o, t] = await Promise.all([
      getProfileOverview(scopeType.value, scopeId.value, granularity.value),
      getProfileTrends(scopeType.value, scopeId.value, granularity.value),
    ])
    overview.value = o.data
    trends.value = t.data
    pendingPage.value = 0
    await loadPending()
    await nextTick()
    renderCharts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function onResize() {
  charts.forEach((c) => c.resize())
  shareChart?.resize()
}

onMounted(async () => {
  if (!can('profile.security') && !can('profile.security.query')) {
    ElMessage.warning('无漏洞画像权限')
    await router.replace('/assets/projects')
    return
  }
  try {
    const [p, s, sub] = await Promise.all([listProjects(), listAppSystems(), listAppSubsystems()])
    projects.value = p.data
    systems.value = s.data
    subsystems.value = sub.data
    if (!scopeId.value) {
      scopeId.value = scopeOptions.value[0]?.id
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
  await load()
  window.addEventListener('resize', onResize)
  window.addEventListener('buque-theme', renderCharts)
})

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  window.removeEventListener('buque-theme', renderCharts)
  disposeCharts()
})

watch(
  () => [route.query.scopeType, route.query.scopeId],
  () => {
    if (route.query.scopeType) scopeType.value = String(route.query.scopeType)
    if (route.query.scopeId) scopeId.value = Number(route.query.scopeId)
    load()
  },
)
</script>

<style scoped>
.title-with-back {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.title-with-back h1 {
  margin: 0;
}
.back-btn {
  flex-shrink: 0;
  color: var(--muted, var(--el-text-color-secondary));
}
.back-arrow {
  margin-right: 2px;
}
.sec-profile-trends-title {
  font-size: 14px;
  font-weight: 600;
  margin: 4px 0 12px;
}
.scope-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 14px;
  line-height: 1.5;
}
.scope-label {
  color: var(--el-text-color-secondary);
  flex-shrink: 0;
}
.scope-value {
  color: var(--el-text-color-primary);
  font-weight: 600;
}
.pending-filter {
  margin-bottom: 8px;
}
.pending-pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.profile-stat-row {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 12px;
}
.profile-stat-row .stat-card {
  min-width: 0;
  width: 100%;
  box-sizing: border-box;
}
.dist-layout {
  display: grid;
  grid-template-columns: minmax(260px, 360px) minmax(0, 1fr);
  gap: 16px;
  align-items: stretch;
}
.dist-chart-wrap {
  position: relative;
  overflow: hidden;
  min-width: 0;
}
.dist-chart {
  width: 100%;
  height: 280px;
}
.dist-child-name {
  color: var(--el-text-color-regular);
}
@media (max-width: 1100px) {
  .profile-stat-row {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .dist-layout {
    grid-template-columns: 1fr;
  }
}
@media (max-width: 640px) {
  .profile-stat-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
