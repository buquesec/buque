<template>
  <div class="page">
    <h2 class="page-title">扫描对比</h2>
    <el-card shadow="never" style="margin-bottom: 16px">
      <el-form class="compare-form" label-width="100px" @submit.prevent>
        <el-form-item label="对比维度">
          <el-radio-group v-model="mode" @change="onModeChange">
            <el-radio-button value="job">同步作业</el-radio-button>
            <el-radio-button value="task">任务全量</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <div class="compare-grid">
          <div class="compare-col">
            <el-form-item label="基线任务" required>
              <el-select
                v-model="base"
                filterable
                placeholder="选择任务"
                style="width: 100%"
                @change="onBaseTaskChange"
              >
                <el-option v-for="t in tasks" :key="t.id" :label="`${t.id} - ${t.name}`" :value="t.id" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="mode === 'job'" label="基线作业" required>
              <el-select
                v-model="baseJob"
                filterable
                :loading="baseJobsLoading"
                placeholder="选择同步作业"
                style="width: 100%"
              >
                <el-option
                  v-for="j in baseJobs"
                  :key="j.id"
                  :label="jobLabel(j)"
                  :value="j.id"
                />
              </el-select>
            </el-form-item>
          </div>

          <div class="compare-col">
            <el-form-item label="对比任务" required>
              <el-select
                v-model="target"
                filterable
                placeholder="选择任务"
                style="width: 100%"
                @change="onTargetTaskChange"
              >
                <el-option v-for="t in tasks" :key="t.id" :label="`${t.id} - ${t.name}`" :value="t.id" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="mode === 'job'" label="对比作业" required>
              <el-select
                v-model="targetJob"
                filterable
                :loading="targetJobsLoading"
                placeholder="选择同步作业"
                style="width: 100%"
              >
                <el-option
                  v-for="j in targetJobs"
                  :key="j.id"
                  :label="jobLabel(j)"
                  :value="j.id"
                />
              </el-select>
            </el-form-item>
          </div>
        </div>

        <el-form-item>
          <el-button v-if="can('discovery.compare.run')" type="primary" :loading="loading" @click="runCompare">
            对比
          </el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <template v-if="result">
      <div class="summary-cards">
        <div class="sum-card sum-added" @click="setVulnTab('added')">
          <div class="sum-num">{{ result.vulnDiff?.added?.length || 0 }}</div>
          <div class="sum-label">新入库</div>
        </div>
        <div class="sum-card sum-fixed" @click="setVulnTab('fixed')">
          <div class="sum-num">{{ result.vulnDiff?.fixed?.length || 0 }}</div>
          <div class="sum-label">已修复</div>
        </div>
        <div class="sum-card sum-open" @click="setVulnTab('open')">
          <div class="sum-num">{{ result.vulnDiff?.open?.length || 0 }}</div>
          <div class="sum-label">仍开放</div>
        </div>
        <div class="sum-card sum-regressed" @click="setVulnTab('regressed')">
          <div class="sum-num">{{ result.vulnDiff?.regressed?.length || 0 }}</div>
          <div class="sum-label">回归</div>
        </div>
        <div class="sum-card sum-net">
          <div class="sum-num">{{ netChangeText }}</div>
          <div class="sum-label">净变化</div>
        </div>
      </div>

      <el-tabs v-model="activeLayer">
        <el-tab-pane label="漏洞层" name="vuln">
          <el-tabs v-model="activeVulnTab" type="border-card">
            <el-tab-pane
              v-for="grp in vulnGroups"
              :key="grp.key"
              :name="grp.key"
            >
              <template #label>
                <span>{{ grp.label }} <el-badge :value="grp.rows.length" :type="grp.badge" /></span>
              </template>
              <el-table :data="grp.rows" stripe>
                <el-table-column prop="vulnerabilityId" label="漏洞 ID" width="90" />
                <el-table-column label="标题" min-width="220">
                  <template #default="{ row }">
                    <el-link type="primary" @click="openVuln(row.vulnerabilityId)">{{ row.title }}</el-link>
                  </template>
                </el-table-column>
                <el-table-column label="级别" width="100">
                  <template #default="{ row }">
                    <el-tag :type="severityTagType(row.severityLevel)" effect="dark" size="small">
                      {{ severityLabel(row.severityLevel) }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" width="150" />
                <el-table-column prop="dispositionStatus" label="状态" width="120" />
              </el-table>
              <el-empty v-if="!grp.rows.length" description="无数据" :image-size="60" />
            </el-tab-pane>
          </el-tabs>
        </el-tab-pane>

        <el-tab-pane label="发现层" name="finding">
          <el-tabs v-model="activeFindingTab" type="border-card">
            <el-tab-pane
              v-for="grp in findingGroups"
              :key="grp.key"
              :name="grp.key"
            >
              <template #label>
                <span>{{ grp.label }} <el-badge :value="grp.rows.length" :type="grp.badge" /></span>
              </template>
              <el-table :data="grp.rows" stripe>
                <el-table-column prop="matchKey" label="匹配键" min-width="150" show-overflow-tooltip />
                <el-table-column label="标题" min-width="200">
                  <template #default="{ row }">
                    <el-link v-if="row.vulnerabilityId" type="primary" @click="openVuln(row.vulnerabilityId)">
                      {{ row.title }}
                    </el-link>
                    <span v-else>{{ row.title }}</span>
                  </template>
                </el-table-column>
                <el-table-column label="级别" width="100">
                  <template #default="{ row }">
                    <el-tag :type="severityTagType(row.severityLevel)" effect="dark" size="small">
                      {{ severityLabel(row.severityLevel) }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" width="150" />
                <el-table-column prop="ingestResult" label="入库结果" width="150" />
              </el-table>
              <el-empty v-if="!grp.rows.length" description="无数据" :image-size="60" />
            </el-tab-pane>
          </el-tabs>
        </el-tab-pane>
      </el-tabs>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  compareScans,
  getScanTaskDetail,
  listScanTasks,
  type ScanTask,
  type ScanTaskDetail,
} from '@/api/discovery'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'
import { severityLabel, severityTagType } from '@/utils/severity'

type SyncJobOption = NonNullable<ScanTaskDetail['syncJobs']>[number]

const { can } = usePermission()

const route = useRoute()
const router = useRouter()
const tasks = ref<ScanTask[]>([])
const mode = ref<'job' | 'task'>('job')
const base = ref<number>()
const target = ref<number>()
const baseJob = ref<number>()
const targetJob = ref<number>()
const baseJobs = ref<SyncJobOption[]>([])
const targetJobs = ref<SyncJobOption[]>([])
const baseJobsLoading = ref(false)
const targetJobsLoading = ref(false)
const loading = ref(false)
const result = ref<any>(null)
const activeLayer = ref<'vuln' | 'finding'>('vuln')
const activeVulnTab = ref('added')
const activeFindingTab = ref('newlyReported')

const vulnGroups = computed(() => {
  const d = result.value?.vulnDiff || {}
  return [
    { key: 'added', label: '新入库', badge: 'danger', rows: d.added || [] },
    { key: 'fixed', label: '已修复', badge: 'success', rows: d.fixed || [] },
    { key: 'open', label: '仍开放', badge: 'warning', rows: d.open || [] },
    { key: 'regressed', label: '回归', badge: 'primary', rows: d.regressed || [] },
  ]
})

const findingGroups = computed(() => {
  const d = result.value?.findingDiff || {}
  return [
    { key: 'newlyReported', label: '新增上报', badge: 'danger', rows: d.newlyReported || [] },
    { key: 'reReported', label: '再次上报', badge: 'warning', rows: d.reReported || [] },
    { key: 'notReportedAgain', label: '本次未再上报', badge: 'success', rows: d.notReportedAgain || [] },
    { key: 'updatedIngest', label: '更新入库', badge: 'primary', rows: d.updatedIngest || [] },
  ]
})

const netChangeText = computed(() => {
  const d = result.value?.vulnDiff || {}
  const added = (d.added || []).length
  const fixed = (d.fixed || []).length
  const net = added - fixed
  return (net > 0 ? '+' : '') + net
})

function setVulnTab(key: string) {
  activeLayer.value = 'vuln'
  activeVulnTab.value = key
}

function openVuln(id?: number) {
  if (!id) return
  router.push(`/vulnerabilities/${id}`)
}

function jobLabel(j: SyncJobOption) {
  const time = j.finishedAt || j.createdAt
  const timeText = time ? formatDateTime(time) : '-'
  return `#${j.id} · ${j.status} · 新增${j.insertedCount}/更新${j.updatedCount} · ${timeText}`
}

async function loadJobs(taskId: number | undefined, which: 'base' | 'target') {
  if (!taskId) {
    if (which === 'base') {
      baseJobs.value = []
      baseJob.value = undefined
    } else {
      targetJobs.value = []
      targetJob.value = undefined
    }
    return
  }
  if (which === 'base') baseJobsLoading.value = true
  else targetJobsLoading.value = true
  try {
    const { data } = await getScanTaskDetail(taskId)
    const jobs = data.syncJobs || []
    if (which === 'base') {
      baseJobs.value = jobs
      baseJob.value = jobs[0]?.id
    } else {
      targetJobs.value = jobs
      // 同任务时默认选第二条（更早的作业），便于作业对比
      if (base.value === taskId && jobs.length >= 2) {
        targetJob.value = jobs[1]?.id
      } else {
        targetJob.value = jobs[0]?.id
      }
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
    if (which === 'base') {
      baseJobs.value = []
      baseJob.value = undefined
    } else {
      targetJobs.value = []
      targetJob.value = undefined
    }
  } finally {
    if (which === 'base') baseJobsLoading.value = false
    else targetJobsLoading.value = false
  }
}

async function onBaseTaskChange() {
  result.value = null
  if (mode.value === 'job') await loadJobs(base.value, 'base')
}

async function onTargetTaskChange() {
  result.value = null
  if (mode.value === 'job') await loadJobs(target.value, 'target')
}

async function onModeChange() {
  result.value = null
  if (mode.value === 'job') {
    await Promise.all([loadJobs(base.value, 'base'), loadJobs(target.value, 'target')])
  } else {
    baseJob.value = undefined
    targetJob.value = undefined
  }
}

onMounted(async () => {
  try {
    const { data } = await listScanTasks({ page: 0, size: 200 })
    const list = data.content || []
    tasks.value = list
    if (route.query.base) base.value = Number(route.query.base)
    else if (list.length >= 1) base.value = list[0].id
    if (list.length >= 2) target.value = list.find((t) => t.id !== base.value)?.id || list[1].id
    else target.value = base.value
    if (mode.value === 'job') {
      await Promise.all([loadJobs(base.value, 'base'), loadJobs(target.value, 'target')])
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
})

watch(
  () => route.query.base,
  async (v) => {
    if (v) {
      base.value = Number(v)
      if (mode.value === 'job') await loadJobs(base.value, 'base')
    }
  },
)

async function runCompare() {
  if (!base.value || !target.value) {
    ElMessage.warning('请选择基线与对比任务')
    return
  }
  if (mode.value === 'job') {
    if (!baseJob.value || !targetJob.value) {
      ElMessage.warning('请选择基线与对比的同步作业')
      return
    }
    if (baseJob.value === targetJob.value) {
      ElMessage.warning('请选择两次不同的同步作业进行对比')
      return
    }
  }
  loading.value = true
  try {
    const { data } = await compareScans(base.value, target.value, 'both', {
      baseJob: mode.value === 'job' ? baseJob.value : undefined,
      targetJob: mode.value === 'job' ? targetJob.value : undefined,
    })
    result.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.compare-form {
  max-width: 960px;
}
.compare-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px 24px;
}
.hint {
  margin-left: 12px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.summary-cards {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 12px;
  margin-bottom: 16px;
}
.sum-card {
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 8px;
  padding: 16px 12px;
  text-align: center;
  cursor: pointer;
  transition: box-shadow 0.2s, transform 0.2s;
  background: var(--el-bg-color);
}
.sum-card:hover {
  box-shadow: var(--el-box-shadow-light);
  transform: translateY(-2px);
}
.sum-num {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.1;
}
.sum-label {
  margin-top: 6px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.sum-added .sum-num { color: var(--el-color-danger); }
.sum-fixed .sum-num { color: var(--el-color-success); }
.sum-open .sum-num { color: var(--el-color-warning); }
.sum-regressed .sum-num { color: var(--el-color-primary); }
.sum-net { cursor: default; }
.sum-net:hover { box-shadow: none; transform: none; }
.sum-net .sum-num { color: var(--el-text-color-primary); }
@media (max-width: 900px) {
  .summary-cards {
    grid-template-columns: repeat(2, 1fr);
  }
}
@media (max-width: 900px) {
  .compare-grid {
    grid-template-columns: 1fr;
  }
}
</style>
