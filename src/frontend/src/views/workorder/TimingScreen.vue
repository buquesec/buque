<template>
  <div ref="rootEl" class="screen">
    <header class="screen-top">
      <div>
        <h1>处理时效</h1>
      </div>
      <div class="screen-tools">
        <div class="lens" role="group" aria-label="统计视角">
          <button type="button" :class="{ active: lens === 'overview' }" @click="setLens('overview')">总览</button>
          <button type="button" :class="{ active: lens === 'system' }" @click="setLens('system')">系统</button>
          <button type="button" :class="{ active: lens === 'priority' }" @click="setLens('priority')">优先级</button>
          <button type="button" :class="{ active: lens === 'assignee' }" @click="setLens('assignee')">处理人</button>
          <button type="button" :class="{ active: lens === 'trend' }" @click="setLens('trend')">趋势</button>
        </div>
        <el-select v-model="range" style="width: 120px" @change="load">
          <el-option label="近 7 天" value="7d" />
          <el-option label="近 30 天" value="30d" />
          <el-option label="近 90 天" value="90d" />
        </el-select>
        <el-button :loading="loading" @click="load">刷新</el-button>
        <el-button @click="toggleFull">{{ full ? '退出全屏' : '全屏' }}</el-button>
      </div>
    </header>

    <p v-if="error" class="page-hint">{{ error }}</p>

    <section class="kpis">
      <article class="kpi">
        <span>还没开单</span>
        <strong>{{ data.notOpened }}</strong>
        <em>已等待 {{ duration(data.notOpenedMedianHours) }}</em>
      </article>
      <article class="kpi">
        <span>开了还没动手</span>
        <strong>{{ data.openedIdle }}</strong>
        <em>发现到开单 {{ duration(data.discoverToOpenMedianHours) }}</em>
      </article>
      <article class="kpi">
        <span>正在办理</span>
        <strong>{{ data.handling }}</strong>
        <em>开单到动手 {{ duration(data.openToStartMedianHours) }}</em>
      </article>
      <article class="kpi">
        <span>期内办完</span>
        <strong>{{ data.closed }}</strong>
        <em>发现到办完 {{ duration(data.discoverToCloseMedianHours) }}</em>
      </article>
      <article class="kpi accent">
        <span>动手到办完</span>
        <strong>{{ duration(data.startToCloseMedianHours) }}</strong>
        <em>中位数 · 近 {{ data.rangeDays }} 天</em>
      </article>
    </section>

    <section class="board" :class="{ single: lens === 'trend' }">
      <div class="panel">
        <header>{{ chartTitle }}</header>
        <div ref="chartEl" class="chart" />
      </div>
      <div v-if="lens !== 'trend'" class="panel">
        <header>{{ sideTitle }}</header>
        <template v-if="lens === 'overview'">
          <button
            v-for="row in data.slowTickets"
            :key="row.workOrderId"
            type="button"
            class="slow"
            @click="router.push(`/work-orders/${row.workOrderId}`)"
          >
            <div>
              <b>{{ row.ticketNo }}</b>
              <span>{{ row.title }}</span>
            </div>
            <div class="slow-meta">
              <span>{{ row.stageName }}</span>
              <strong>{{ duration(row.hours) }}</strong>
            </div>
          </button>
          <p v-if="!data.slowTickets.length" class="empty">当前没有停留中的工单</p>
        </template>
        <template v-else-if="lens === 'system'">
          <div v-for="row in data.modules || []" :key="row.systemName + row.name" class="slow static">
            <div>
              <b>{{ row.name }}</b>
              <span>{{ row.systemName }}</span>
            </div>
            <div class="slow-meta">
              <span>在办 {{ row.openCount }}</span>
              <strong>{{ duration(row.currentDwellMedianHours) }}</strong>
            </div>
          </div>
          <p v-if="!(data.modules || []).length" class="empty">当前没有在办的模块</p>
        </template>
        <template v-else-if="lens === 'priority'">
          <div v-for="row in data.priorities || []" :key="row.name" class="slow static">
            <div>
              <b>{{ row.name }}</b>
              <span>在办 {{ row.openCount }} · 期内办完 {{ row.closed }}</span>
            </div>
            <div class="slow-meta">
              <span>当前停留</span>
              <strong>{{ duration(row.currentDwellMedianHours) }}</strong>
            </div>
          </div>
        </template>
        <template v-else>
          <button
            v-for="row in data.assignees || []"
            :key="row.name"
            type="button"
            class="slow"
            :disabled="!row.workOrderId"
            @click="row.workOrderId && router.push(`/work-orders/${row.workOrderId}`)"
          >
            <div>
              <b>{{ row.name }}</b>
              <span>在办 {{ row.openCount }} · 未动手 {{ row.idleCount }}</span>
            </div>
            <div class="slow-meta">
              <span>{{ row.longestStage || '当前停留' }}</span>
              <strong>{{ duration(row.longestHours) }}</strong>
            </div>
          </button>
          <p v-if="!(data.assignees || []).length" class="empty">当前没有在办的处理人</p>
        </template>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import * as echarts from 'echarts'
import { getTimingScreen, type TimingScreen } from '@/api/timing'
import { chartPalette } from '@/utils/theme'

const router = useRouter()
const rootEl = ref<HTMLElement>()
const chartEl = ref<HTMLElement>()
const range = ref('30d')
const lens = ref<'overview' | 'system' | 'priority' | 'assignee' | 'trend'>('overview')
const loading = ref(false)
const error = ref('')
const full = ref(false)
const data = ref<TimingScreen>({
  rangeDays: 30,
  notOpened: 0,
  notOpenedMedianHours: null,
  openedIdle: 0,
  handling: 0,
  closed: 0,
  discoverToOpenMedianHours: null,
  openToStartMedianHours: null,
  startToCloseMedianHours: null,
  discoverToCloseMedianHours: null,
  stages: [],
  slowTickets: [],
  systems: [],
  modules: [],
  priorities: [],
  assignees: [],
  trends: [],
})
let chart: echarts.ECharts | null = null
let timer = 0

const chartTitle = computed(() => {
  if (lens.value === 'system') return '系统 · 发现到办完'
  if (lens.value === 'priority') return '优先级 · 开单到动手 / 动手到办完'
  if (lens.value === 'assignee') return '处理人 · 在办张数'
  if (lens.value === 'trend') return '发现到动手、动手到办完'
  return '节点停留'
})
const sideTitle = computed(() => {
  if (lens.value === 'system') return '模块 · 当前停留'
  if (lens.value === 'priority') return '各优先级当前停留'
  if (lens.value === 'assignee') return '在办负荷'
  return '当前停得最久'
})

function setLens(next: typeof lens.value) {
  lens.value = next
  nextTick(render)
}

function duration(hours: number | null | undefined) {
  if (hours == null) return '-'
  if (hours < 1) return `${Math.max(1, Math.round(hours * 60))} 分钟`
  if (hours < 48) return `${Math.round(hours * 10) / 10} 小时`
  return `${Math.round((hours / 24) * 10) / 10} 天`
}

function render() {
  if (!chartEl.value) return
  chart?.dispose()
  chart = echarts.init(chartEl.value)
  const palette = chartPalette()
  const axis = {
    axisLabel: { color: palette.text },
    splitLine: { lineStyle: { color: palette.line } },
  }
  if (lens.value === 'system') {
    const rows = [...(data.value.systems || [])].reverse()
    chart.setOption(barOption(palette, rows.map((row) => row.name), '发现到办完', rows.map((row) => row.discoverToCloseMedianHours || 0), axis))
    return
  }
  if (lens.value === 'priority') {
    const rows = data.value.priorities || []
    chart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: ['开单到动手', '动手到办完'], textStyle: { color: palette.text }, top: 0 },
      grid: { left: 48, right: 24, top: 36, bottom: 28 },
      xAxis: { type: 'category', data: rows.map((row) => row.name), axisLabel: { color: palette.text } },
      yAxis: { type: 'value', name: '小时', ...axis },
      series: [
        { name: '开单到动手', type: 'bar', data: rows.map((row) => row.openToStartMedianHours || 0), itemStyle: { color: palette.accent } },
        { name: '动手到办完', type: 'bar', data: rows.map((row) => row.startToCloseMedianHours || 0), itemStyle: { color: palette.danger } },
      ],
    })
    return
  }
  if (lens.value === 'assignee') {
    const rows = [...(data.value.assignees || [])].reverse()
    chart.setOption(barOption(palette, rows.map((row) => row.name), '在办', rows.map((row) => row.openCount || 0), axis, '张'))
    return
  }
  if (lens.value === 'trend') {
    const rows = data.value.trends || []
    chart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: ['开单到动手', '动手到办完'], textStyle: { color: palette.text }, top: 0 },
      grid: { left: 48, right: 24, top: 36, bottom: 28 },
      xAxis: { type: 'category', data: rows.map((row) => row.name), axisLabel: { color: palette.text } },
      yAxis: { type: 'value', name: '小时', ...axis },
      series: [
        { name: '开单到动手', type: 'bar', data: rows.map((row) => row.openToStartMedianHours || 0), itemStyle: { color: palette.accent } },
        { name: '动手到办完', type: 'bar', data: rows.map((row) => row.startToCloseMedianHours || 0), itemStyle: { color: palette.danger } },
      ],
    })
    return
  }
  const rows = [...data.value.stages].reverse()
  chart.setOption(barOption(palette, rows.map((row) => row.name), '中位停留', rows.map((row) => row.medianHours || 0), axis))
  chart.off('click')
  chart.on('click', (params) => {
    const hit = rows[params.dataIndex as number]
    if (hit?.slowWorkOrderId) router.push(`/work-orders/${hit.slowWorkOrderId}`)
  })
}

function barOption(
  palette: ReturnType<typeof chartPalette>,
  names: string[],
  seriesName: string,
  values: number[],
  axis: { axisLabel: { color: string }; splitLine: { lineStyle: { color: string } } },
  unit = '小时',
) {
  return {
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    grid: { left: 120, right: 28, top: 16, bottom: 28 },
    xAxis: { type: 'value', name: unit, ...axis },
    yAxis: {
      type: 'category',
      data: names,
      axisLabel: { color: palette.text, width: 100, overflow: 'truncate' },
      axisLine: { show: false },
      axisTick: { show: false },
    },
    series: [
      {
        name: seriesName,
        type: 'bar',
        data: values,
        itemStyle: { color: palette.accent, borderRadius: [0, 4, 4, 0] },
        barMaxWidth: 18,
        label: {
          show: true,
          position: 'right',
          color: palette.text,
          formatter: ({ value }: { value?: number | string }) => (unit === '张' ? String(value ?? 0) : duration(Number(value))),
        },
      },
    ],
  }
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const { data: body } = await getTimingScreen(range.value)
    data.value = body
    await nextTick()
    render()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

function onResize() {
  chart?.resize()
}

function onFullChange() {
  full.value = document.fullscreenElement === rootEl.value
}

async function toggleFull() {
  if (!rootEl.value) return
  if (document.fullscreenElement === rootEl.value) {
    await document.exitFullscreen()
  } else {
    await rootEl.value.requestFullscreen()
  }
}

onMounted(() => {
  load()
  timer = window.setInterval(load, 60_000)
  window.addEventListener('resize', onResize)
  window.addEventListener('buque-theme', render)
  document.addEventListener('fullscreenchange', onFullChange)
})

onBeforeUnmount(() => {
  window.clearInterval(timer)
  window.removeEventListener('resize', onResize)
  window.removeEventListener('buque-theme', render)
  document.removeEventListener('fullscreenchange', onFullChange)
  chart?.dispose()
})
</script>

<style scoped>
.screen {
  min-height: 100%;
  padding: 18px 22px 28px;
  background: var(--bg);
}
.screen:fullscreen {
  overflow: auto;
  background: var(--bg);
}
.screen-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  margin-bottom: 18px;
}
.screen-top h1 {
  margin: 0;
  font-size: 32px;
  letter-spacing: 0.04em;
}
.screen-tools {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
  justify-content: flex-end;
}
.lens {
  display: inline-flex;
  padding: 2px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--bg-elevated);
}
.lens button {
  border: 0;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 13px;
  padding: 4px 10px;
  border-radius: 999px;
  cursor: pointer;
}
.lens button.active {
  background: var(--accent);
  color: var(--btn-ink);
}
.board.single {
  grid-template-columns: 1fr;
}
.slow.static {
  cursor: default;
}
.kpis {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px;
}
.kpi {
  padding: 16px 18px 14px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--bg-elevated);
}
.kpi span,
.kpi em {
  display: block;
  color: var(--muted);
  font-style: normal;
  font-size: 13px;
}
.kpi strong {
  display: block;
  margin: 8px 0 6px;
  font-size: 40px;
  line-height: 1;
  font-weight: 720;
}
.kpi.accent strong {
  color: var(--accent);
}
.board {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(320px, 0.8fr);
  gap: 12px;
  margin-top: 12px;
}
.panel {
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--bg-elevated);
  padding: 14px 16px 16px;
  min-height: 460px;
}
.panel header {
  font-size: 16px;
  font-weight: 650;
  margin-bottom: 8px;
}
.chart {
  height: 420px;
}
.slow {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
  margin: 0 0 8px;
  padding: 12px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: transparent;
  color: inherit;
  text-align: left;
  cursor: pointer;
}
.slow b {
  display: block;
  font-size: 14px;
}
.slow span {
  color: var(--muted);
}
.slow-meta {
  text-align: right;
  flex-shrink: 0;
}
.slow-meta strong {
  display: block;
  font-size: 22px;
}
.empty {
  color: var(--muted);
}
@media (max-width: 1100px) {
  .kpis,
  .board {
    grid-template-columns: 1fr;
  }
}
</style>
