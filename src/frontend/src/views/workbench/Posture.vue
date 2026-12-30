<template>
  <div class="page">
    <div class="page-topbar">
      <div>
        <h1>漏洞态势</h1>
        <p v-if="data?.ready && data.computedAtText" class="page-hint">统计截至 {{ data.computedAtText }}，计划 {{ data.planCron }}</p>
      </div>
      <div class="toolbar-actions">
        <el-select v-model="range" style="width: 140px" @change="load">
          <el-option label="近 7 天" value="7d" />
          <el-option label="近 30 天" value="30d" />
          <el-option label="近 90 天" value="90d" />
        </el-select>
        <el-select v-model="projectId" clearable placeholder="我的数据范围 · 全部" style="width: 220px" @change="load">
          <el-option
            v-for="p in projects"
            :key="p.id"
            :label="p.name"
            :value="p.id"
          />
        </el-select>
        <el-button :loading="loading" @click="load">刷新</el-button>
      </div>
    </div>

    <div class="page-body">
      <div v-if="error" class="page-hint">{{ error }}</div>
      <div v-if="data && !data.ready" class="page-hint">{{ data.emptyMessage || '还没有统计' }}</div>
      <p v-if="data?.ready && movementLine" class="movement">{{ movementLine }}</p>
      <div v-if="data?.ready" class="kpi-row">
        <button
          v-for="card in pressureCards"
          :key="card.key"
          type="button"
          class="kpi-card"
          :class="card.tone"
          @click="go(card.to)"
        >
          <div class="kpi-label">{{ card.label }}</div>
          <div class="kpi-value">{{ shown[card.key] ?? card.value }}</div>
          <div class="kpi-sub">{{ card.sub }}</div>
        </button>
      </div>
      <!-- 这三项为 0 时收成一行。不为 0 时回到上面的大数字。 -->
      <div v-if="data?.ready && quietCards.length" class="quiet-row">
        <button
          v-for="card in quietCards"
          :key="card.key"
          type="button"
          class="quiet-item"
          @click="go(card.to)"
        >
          <span>{{ card.label }}</span>
          <b>{{ shown[card.key] ?? card.value }}</b>
          <small>{{ card.sub }}</small>
        </button>
      </div>
      <div v-if="data?.ready" class="flow-row">
        <div>
          <span>进来</span>
          <b>{{ shown.flowIn ?? data.kpis?.newCount ?? 0 }}</b>
        </div>
        <i class="flow-arrow" aria-hidden="true"></i>
        <div>
          <span>关掉</span>
          <b>{{ shown.flowOut ?? data.kpis?.closedCount ?? 0 }}</b>
        </div>
        <i class="flow-arrow" aria-hidden="true"></i>
        <div>
          <span>还在跟踪</span>
          <b>{{ shown.flowStock ?? data.kpis?.pending ?? 0 }}</b>
        </div>
      </div>

      <div v-if="data?.ready" class="mid-grid">
        <el-card shadow="never" class="proto-card">
          <template #header>
            <div class="card-head">
              <span>应用系统待跟踪 Top</span>
              <el-button link type="primary" @click="go('/assets/app-systems')">资产库</el-button>
            </div>
          </template>
          <div ref="sysBarEl" class="chart-box" />
        </el-card>
        <el-card shadow="never" class="proto-card">
          <template #header>
            <div class="card-head">
              <span>存量 / 新增 / 关闭</span>
              <span class="muted">{{ trendHint }}</span>
            </div>
          </template>
          <div ref="stockEl" class="chart-box" />
        </el-card>
      </div>

      <div v-if="data?.ready" class="mid-grid">
        <el-card shadow="never" class="proto-card">
          <template #header>
            <div class="card-head">
              <span>高危及以上漏洞名称排行</span>
              <el-button link type="primary" @click="goHighList()">漏洞列表</el-button>
            </div>
          </template>
          <div ref="nameBarEl" class="chart-box" />
        </el-card>
        <el-card shadow="never" class="proto-card">
          <template #header>
            <div class="card-head">
              <span>高危及以上发展趋势</span>
              <span class="muted">未关闭 · {{ trendHint }}</span>
            </div>
          </template>
          <div ref="highTrendEl" class="chart-box" />
        </el-card>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { chartPalette } from '@/utils/theme'
import * as echarts from 'echarts'
import { listProjects, type ProjectAsset } from '@/api/asset'
import { getPostureOverview, type PostureOverview } from '@/api/posture'

const router = useRouter()
const range = ref('30d')
const projectId = ref<number | undefined>(undefined)
const projects = ref<ProjectAsset[]>([])
const loading = ref(false)
const error = ref('')
const data = ref<PostureOverview | null>(null)

const sysBarEl = ref<HTMLDivElement>()
const stockEl = ref<HTMLDivElement>()
const nameBarEl = ref<HTMLDivElement>()
const highTrendEl = ref<HTMLDivElement>()
let sysBarChart: echarts.ECharts | null = null
let stockChart: echarts.ECharts | null = null
let nameBarChart: echarts.ECharts | null = null
let highTrendChart: echarts.ECharts | null = null

const trendHint = computed(() => (range.value === '7d' ? '按日' : '按周'))
const shown = reactive<Record<string, number>>({})
let numberFrame = 0

const movementLine = computed(() => {
  const k = data.value?.kpis
  if (!k) return ''
  const wow = k.pendingWoW ?? 0
  const wowText = wow > 0 ? `待跟踪较上周多 ${wow}` : wow < 0 ? `待跟踪较上周少 ${Math.abs(wow)}` : '待跟踪与上周持平'
  const span = range.value === '7d' ? '近 7 天' : range.value === '90d' ? '近 90 天' : '近 30 天'
  return `${wowText}。${span}新增 ${k.newCount ?? 0}，关闭 ${k.closedCount ?? 0}。高危未关闭 ${k.highOpen ?? 0}，严重 ${k.criticalOpen ?? 0}。`
})

const quietKeys = ['reg', 'wo', 'gate']
const pressureCards = computed(() => kpiCards.value.filter((card) => !quietKeys.includes(card.key) || Number(card.value) !== 0))
const quietCards = computed(() => kpiCards.value.filter((card) => quietKeys.includes(card.key) && Number(card.value) === 0))

const kpiCards = computed(() => {
  const k = data.value?.kpis
  const pending = k?.pending ?? 0
  const wow = k?.pendingWoW ?? 0
  return [
    {
      key: 'pending',
      label: '待跟踪存量',
      value: String(pending),
      sub: `较上周 ${formatDelta(wow)}`,
      tone: '',
      to: listQuery({ dispositionStatus: 'PENDING', stockExempt: '1' }),
    },
    {
      key: 'high',
      label: '高危+未关闭',
      value: String(k?.highOpen ?? 0),
      sub: `含严重 ${k?.criticalOpen ?? 0}`,
      tone: 'danger',
      to: listQuery({ severity: 'HIGH_PLUS', dispositionStatus: 'OPEN', stockExempt: '1' }),
    },
    {
      key: 'new',
      label: range.value === '7d' ? '近 7 天新增' : range.value === '90d' ? '近 90 天新增' : '近 30 天新增',
      value: String(k?.newCount ?? 0),
      sub: `同期关闭 ${k?.closedCount ?? 0}`,
      tone: '',
      to: listQuery({ createdFrom: rangeSpan().from, createdTo: rangeSpan().to }),
    },
    {
      key: 'reg',
      label: '监管未闭环',
      value: String(k?.regulatoryOpen ?? 0),
      sub: `${k?.regulatoryOverdue ?? 0} 条已过整改日`,
      tone: 'warn',
      to: listQuery({ regulatory: 'true', dispositionStatus: 'OPEN', stockExempt: '1' }),
    },
    {
      key: 'wo',
      label: '超期工单',
      value: String(k?.workOrderOverdue ?? 0),
      sub: `待审批 ${k?.workOrderPendingApproval ?? 0}`,
      tone: 'warn',
      to: '/work-orders/todos?view=OVERDUE',
    },
    {
      key: 'gate',
      label: '门禁失败',
      value: String(k?.gateFail ?? 0),
      sub: '近 7 天任务',
      tone: '',
      to: gateQuery(),
    },
  ]
})

function playNumbers() {
  cancelAnimationFrame(numberFrame)
  const targets: Record<string, number> = {}
  for (const card of kpiCards.value) targets[card.key] = Number(card.value) || 0
  const k = data.value?.kpis
  targets.flowIn = k?.newCount ?? 0
  targets.flowOut = k?.closedCount ?? 0
  targets.flowStock = k?.pending ?? 0
  const from = { ...shown }
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  if (reduce) {
    Object.assign(shown, targets)
    return
  }
  const start = performance.now()
  const step = (now: number) => {
    const t = Math.min(1, (now - start) / 640)
    const eased = 1 - (1 - t) ** 3
    for (const key of Object.keys(targets)) {
      shown[key] = Math.round((from[key] ?? 0) + (targets[key] - (from[key] ?? 0)) * eased)
    }
    if (t < 1) numberFrame = requestAnimationFrame(step)
  }
  numberFrame = requestAnimationFrame(step)
}

function formatDelta(n: number) {
  if (n > 0) return `+${n}`
  if (n < 0) return String(n)
  return '0'
}

function gateQuery() {
  const params = new URLSearchParams({
    gateResult: 'FAIL',
    gateFrom: shanghaiDay(6),
    gateTo: shanghaiDay(0),
    postureScope: '1',
  })
  if (projectId.value) params.set('projectAssetId', String(projectId.value))
  return `/discovery/tasks?${params}`
}

function shanghaiDay(daysAgo: number) {
  const base = new Date(Date.now() - daysAgo * 86400000)
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Shanghai',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(base)
}

function rangeSpan() {
  const daysAgo = range.value === '7d' ? 6 : range.value === '90d' ? 89 : 29
  return { from: shanghaiDay(daysAgo), to: shanghaiDay(0) }
}

function listQuery(extra: Record<string, string>) {
  const params = new URLSearchParams(extra)
  if (projectId.value) params.set('projectAssetId', String(projectId.value))
  const qs = params.toString()
  return qs ? `/vulnerabilities?${qs}` : '/vulnerabilities'
}

function go(path: string) {
  router.push(path)
}

function goHighList(keyword?: string, appSystemId?: number) {
  const extra: Record<string, string> = { severity: 'HIGH_PLUS', dispositionStatus: 'OPEN', stockExempt: '1' }
  if (keyword) extra.title = keyword
  if (appSystemId) extra.appSystemId = String(appSystemId)
  router.push(listQuery(extra))
}

function goSystem(id: number | null, series?: string) {
  const extra: Record<string, string> = series === '高危+'
    ? { severity: 'HIGH_PLUS', dispositionStatus: 'OPEN', stockExempt: '1' }
    : { dispositionStatus: 'PENDING', stockExempt: '1' }
  if (id) extra.appSystemId = String(id)
  router.push(listQuery(extra))
}

function axisText() {
  return { color: chartPalette().text, fontSize: 11 }
}

function lineMotion() {
  return {
    type: 'line' as const,
    smooth: false,
    symbolSize: 6,
    animationDuration: 700,
    animationEasing: 'cubicOut' as const,
    endLabel: {
      show: true,
      color: chartPalette().text,
      fontSize: 11,
    },
  }
}

function renderSysBar() {
  if (!sysBarEl.value) return
  sysBarChart?.dispose()
  sysBarChart = echarts.init(sysBarEl.value)
  const rows = [...(data.value?.systemTop || [])].reverse()
  sysBarChart.setOption({
    animationDuration: 700,
    animationEasing: 'cubicOut',
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { data: ['待跟踪', '高危+'], textStyle: { color: chartPalette().text }, top: 0, right: 0 },
    grid: { left: 88, right: 16, top: 32, bottom: 16 },
    xAxis: {
      type: 'value',
      minInterval: 1,
      axisLabel: axisText(),
      splitLine: { lineStyle: { color: chartPalette().line } },
    },
    yAxis: {
      type: 'category',
      data: rows.map((s) => s.name),
      axisLabel: axisText(),
      axisLine: { show: false },
      axisTick: { show: false },
    },
    series: [
      {
        name: '待跟踪',
        type: 'bar',
        data: rows.map((s) => s.pending),
        itemStyle: { color: chartPalette().accent, borderRadius: [0, 3, 3, 0] },
        barMaxWidth: 12,
      },
      {
        name: '高危+',
        type: 'bar',
        data: rows.map((s) => s.high),
        itemStyle: { color: chartPalette().danger, borderRadius: [0, 3, 3, 0] },
        barMaxWidth: 12,
      },
    ],
  })
  sysBarChart.off('click')
  sysBarChart.on('click', (p) => {
    const hit = rows[p.dataIndex as number]
    if (hit) goSystem(hit.id, String(p.seriesName || ''))
  })
}

function renderStock() {
  if (!stockEl.value) return
  stockChart?.dispose()
  stockChart = echarts.init(stockEl.value)
  const t = data.value?.stockTrend
  stockChart.setOption({
    animationDuration: 700,
    animationEasing: 'cubicOut',
    tooltip: { trigger: 'axis' },
    legend: { data: ['存量', '新增', '关闭'], textStyle: { color: chartPalette().text }, top: 0, right: 0 },
    grid: { left: 40, right: 16, top: 32, bottom: 24 },
    xAxis: {
      type: 'category',
      data: t?.labels || [],
      boundaryGap: false,
      axisLabel: axisText(),
      axisLine: { lineStyle: { color: chartPalette().line } },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      axisLabel: axisText(),
      splitLine: { lineStyle: { color: chartPalette().line } },
    },
    series: [
      {
        name: '存量',
        ...lineMotion(),
        data: t?.stock || [],
        itemStyle: { color: '#38bdf8' },
      },
      {
        name: '新增',
        ...lineMotion(),
        data: t?.opened || [],
        itemStyle: { color: chartPalette().danger },
      },
      {
        name: '关闭',
        ...lineMotion(),
        data: t?.closed || [],
        itemStyle: { color: chartPalette().accent },
      },
    ],
  })
}

function renderNameBar() {
  if (!nameBarEl.value) return
  nameBarChart?.dispose()
  nameBarChart = echarts.init(nameBarEl.value)
  const rank = [...(data.value?.highNameRank || [])].reverse()
  nameBarChart.setOption({
    animationDuration: 700,
    animationEasing: 'cubicOut',
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      formatter: (items: Array<{ name: string; value: number }>) => {
        const it = items[0]
        const row = rank.find((r) => r.name === it.name)
        const sev = row?.severity === 'CRITICAL' ? '严重' : '高危'
        return `${it.name}<br/>未关闭 ${it.value}（${sev}）`
      },
    },
    grid: { left: 132, right: 28, top: 8, bottom: 16 },
    xAxis: {
      type: 'value',
      minInterval: 1,
      axisLabel: axisText(),
      splitLine: { lineStyle: { color: chartPalette().line } },
    },
    yAxis: {
      type: 'category',
      data: rank.map((r) => r.name),
      axisLabel: {
        ...axisText(),
        formatter: (v: string) => (v.length > 8 ? `${v.slice(0, 8)}…` : v),
      },
      axisLine: { show: false },
      axisTick: { show: false },
    },
    series: [
      {
        name: '未关闭',
        type: 'bar',
        data: rank.map((r) => ({
          value: r.open,
          itemStyle: { color: r.severity === 'CRITICAL' ? '#f87171' : '#fb923c', borderRadius: [0, 3, 3, 0] },
        })),
        barMaxWidth: 12,
        label: { show: true, position: 'right', color: chartPalette().text, fontSize: 11 },
      },
    ],
  })
  nameBarChart.off('click')
  nameBarChart.on('click', (p) => {
    const hit = rank[p.dataIndex as number]
    if (hit) goHighList(hit.name)
  })
}

function renderHighTrend() {
  if (!highTrendEl.value) return
  highTrendChart?.dispose()
  highTrendChart = echarts.init(highTrendEl.value)
  const t = data.value?.highTrend
  highTrendChart.setOption({
    animationDuration: 700,
    animationEasing: 'cubicOut',
    tooltip: { trigger: 'axis' },
    legend: {
      data: ['严重未关闭', '高危未关闭', '新增', '关闭'],
      textStyle: { color: chartPalette().text },
      top: 0,
      right: 0,
    },
    grid: { left: 40, right: 16, top: 36, bottom: 24 },
    xAxis: {
      type: 'category',
      data: t?.labels || [],
      boundaryGap: false,
      axisLabel: axisText(),
      axisLine: { lineStyle: { color: chartPalette().line } },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      axisLabel: axisText(),
      splitLine: { lineStyle: { color: chartPalette().line } },
    },
    series: [
      {
        name: '严重未关闭',
        ...lineMotion(),
        data: t?.criticalOpen || [],
        itemStyle: { color: chartPalette().danger },
      },
      {
        name: '高危未关闭',
        ...lineMotion(),
        data: t?.highOpen || [],
        itemStyle: { color: '#fb923c' },
      },
      {
        name: '新增',
        ...lineMotion(),
        data: t?.opened || [],
        itemStyle: { color: '#38bdf8' },
      },
      {
        name: '关闭',
        ...lineMotion(),
        data: t?.closed || [],
        itemStyle: { color: chartPalette().accent },
      },
    ],
  })
}

function render() {
  renderSysBar()
  renderStock()
  renderNameBar()
  renderHighTrend()
}

function onResize() {
  sysBarChart?.resize()
  stockChart?.resize()
  nameBarChart?.resize()
  highTrendChart?.resize()
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const { data: body } = await getPostureOverview(range.value, projectId.value)
    data.value = body
    await nextTick()
    if (body?.ready) {
      render()
      playNumbers()
    }
  } catch (e) {
    error.value = (e as Error).message || '加载失败'
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  try {
    const { data: list } = await listProjects()
    projects.value = list || []
  } catch {
    projects.value = []
  }
  await load()
  window.addEventListener('resize', onResize)
  window.addEventListener('buque-theme', render)
})

onBeforeUnmount(() => {
  cancelAnimationFrame(numberFrame)
  window.removeEventListener('resize', onResize)
  window.removeEventListener('buque-theme', render)
  sysBarChart?.dispose()
  stockChart?.dispose()
  nameBarChart?.dispose()
  highTrendChart?.dispose()
})
</script>

<style scoped>
.toolbar-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}
.movement {
  margin: 0 0 12px;
  padding: 10px 12px;
  background: var(--bg-elevated);
  border: 1px solid var(--border);
  font-size: 14px;
}
.kpi-row {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 8px;
}
.quiet-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  margin-bottom: 12px;
  padding: 8px 12px;
  background: var(--chrome);
  border: 1px solid var(--border);
}
.quiet-item {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.quiet-item b {
  color: var(--text);
  font-size: 14px;
}
.flow-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 28px minmax(0, 1fr) 28px minmax(0, 1fr);
  align-items: center;
  gap: 8px;
  margin-bottom: 16px;
  padding: 12px 16px;
  background: var(--bg-elevated);
  border: 1px solid var(--border);
}
.flow-row span {
  display: block;
  color: var(--muted);
  font-size: 12px;
}
.flow-row b {
  font-size: 28px;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
}
.flow-arrow {
  height: 1px;
  background: var(--accent);
  position: relative;
}
.flow-arrow::after {
  content: '';
  position: absolute;
  right: 0;
  top: -3px;
  border-top: 4px solid transparent;
  border-bottom: 4px solid transparent;
  border-left: 6px solid var(--accent);
}
.kpi-card {
  text-align: left;
  background: var(--bg-elevated);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
  cursor: pointer;
  color: inherit;
  font: inherit;
}
.kpi-card:hover {
  border-color: var(--border-strong);
}
.kpi-card.danger {
  border-color: rgba(248, 113, 113, 0.35);
}
.kpi-card.warn {
  border-color: rgba(251, 191, 36, 0.28);
}
.kpi-label {
  color: var(--muted);
  font-size: 12px;
}
.kpi-value {
  margin-top: 6px;
  font-size: 32px;
  font-weight: 650;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}
.kpi-card.danger .kpi-value {
  color: var(--danger);
}
.kpi-card.warn .kpi-value {
  color: var(--warning);
}
.kpi-sub {
  margin-top: 6px;
  font-size: 12px;
  color: var(--muted);
}
.mid-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  margin-bottom: 16px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.muted {
  color: var(--muted);
  font-size: 12px;
  font-weight: 400;
}
.chart-box {
  height: 280px;
  width: 100%;
}
@media (max-width: 1200px) {
  .mid-grid {
    grid-template-columns: 1fr;
  }
}
@media (max-width: 720px) {
  .kpi-row,
  .flow-row {
    grid-template-columns: 1fr;
  }
  .flow-arrow {
    width: 1px;
    height: 16px;
    justify-self: center;
  }
  .flow-arrow::after {
    right: -3px;
    top: auto;
    bottom: 0;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 6px solid var(--accent);
    border-bottom: 0;
  }
}
</style>
