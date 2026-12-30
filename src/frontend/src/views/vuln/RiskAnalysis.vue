<template>
  <div class="page">
    <div class="page-topbar">
      <div class="title-with-help">
        <h1>风险排查</h1>
        <el-popover placement="bottom-start" :width="380" trigger="hover">
          <template #reference>
            <button type="button" class="help-btn" aria-label="风险排查说明">
              <el-icon :size="16"><QuestionFilled /></el-icon>
            </button>
          </template>
          <div class="help-pop">
            <p>应用系统和项目分开看。应用系统从系统点进模块，再看漏洞。项目从项目点进系统、模块，再看漏洞。编号精确匹配。组件名相等，填了版本则受影响版本里要包含它。</p>
          </div>
        </el-popover>
      </div>
    </div>
    <div class="page-body" v-loading="loading">
      <div class="query">
        <el-input
          v-model="draft"
          type="textarea"
          :rows="3"
          placeholder="一行一个。编号写 CVE-2014-3625；组件写 log4j-core，或 log4j-core 2.14.1"
          @keydown.ctrl.enter="search"
        />
        <el-button type="primary" @click="search">查询</el-button>
      </div>

      <el-empty v-if="!searched" description="输入编号或组件后查询" />
      <el-empty v-else-if="!summary.total && !path.projectKey && !path.systemKey && !path.moduleKey" description="没有命中。库里没有带这些编号或组件的漏洞" />

      <template v-else>
        <div class="summary-cards">
          <div class="sum-card">
            <div class="sum-num">{{ summary.systems }}</div>
            <div class="sum-label">涉及系统</div>
          </div>
          <div class="sum-card">
            <div class="sum-num">{{ summary.projects }}</div>
            <div class="sum-label">涉及项目</div>
          </div>
          <div class="sum-card">
            <div class="sum-num">{{ summary.modules }}</div>
            <div class="sum-label">涉及模块</div>
          </div>
          <div class="sum-card">
            <div class="sum-num">{{ summary.total }}</div>
            <div class="sum-label">
              已关闭 {{ summary.closed }} · 进行中 {{ summary.open }}
              <br />
              误报 {{ summary.falsePositive }} · 风险接受 {{ summary.accepted }} · 白名单 {{ summary.whitelist }} · 基线 {{ summary.baseline }}
            </div>
          </div>
        </div>

        <el-tabs v-model="tab" @tab-change="onTab">
          <el-tab-pane label="应用系统" name="app" />
          <el-tab-pane label="项目" name="project" />
        </el-tabs>

        <div class="crumb">
          <button type="button" :class="{ current: atRoot }" @click="backToRoot">
            {{ tab === 'app' ? '全部应用系统' : '全部项目' }}
          </button>
          <template v-if="path.projectName">
            <span class="sep">/</span>
            <button type="button" :class="{ current: level === 'SYSTEM' }" @click="backToProject">{{ path.projectName }}</button>
          </template>
          <template v-if="path.systemName">
            <span class="sep">/</span>
            <button type="button" :class="{ current: level === 'MODULE' }" @click="backToSystem">{{ path.systemName }}</button>
          </template>
          <template v-if="path.moduleName">
            <span class="sep">/</span>
            <span class="current">{{ path.moduleName }}</span>
          </template>
          <span class="crumb-spacer" />
          <el-button :loading="exporting" @click="openExport">导出报告</el-button>
        </div>

        <el-table v-if="level !== 'VULN'" :data="groups">
          <el-table-column :label="nameLabel" min-width="220" show-overflow-tooltip>
            <template #default="{ row }">
              <el-button class="name-link" link type="primary" @click="openGroup(row)">{{ row.name }}</el-button>
            </template>
          </el-table-column>
          <el-table-column v-if="level === 'MODULE'" label="负责人" width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.owner || '-' }}</template>
          </el-table-column>
          <el-table-column :label="childLabel" width="90">
            <template #default="{ row }">{{ row.childCount }}</template>
          </el-table-column>
          <el-table-column prop="closed" label="已关闭" width="90" />
          <el-table-column prop="open" label="进行中" width="90" />
          <el-table-column prop="falsePositive" label="误报" width="80" />
          <el-table-column prop="accepted" label="风险接受" width="100" />
          <el-table-column prop="whitelist" label="白名单" width="90" />
          <el-table-column prop="baseline" label="基线" width="80" />
        </el-table>
        <el-table v-else :data="vulns">
          <el-table-column label="漏洞" min-width="240" show-overflow-tooltip>
            <template #default="{ row }">
              <el-button class="name-link" link type="primary" @click="openVuln(row.id)">{{ row.title }}</el-button>
            </template>
          </el-table-column>
          <el-table-column prop="ref" label="编号 / 组件" min-width="200" show-overflow-tooltip />
          <el-table-column label="状态" width="120">
            <template #default="{ row }">
              <el-tag v-if="row.bucket === 'closed'" type="success" size="small">已关闭</el-tag>
              <el-tag v-else-if="row.bucket === 'open'" type="warning" size="small">进行中</el-tag>
              <el-tag v-else type="info" size="small">{{ row.asideLabel || '另计' }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="total > rowSize" class="pager">
          <el-pagination
            background
            layout="total, prev, pager, next"
            :total="total"
            :page-size="rowSize"
            :current-page="page"
            @current-change="onPage"
          />
        </div>
      </template>
    </div>

    <el-dialog v-model="exportDlg" title="导出报告" width="520px" destroy-on-close>
      <el-form label-width="88px">
        <el-form-item label="范围">{{ exportScope }}</el-form-item>
        <ExportFormatField v-model="exportFormats" />
      </el-form>
      <template #footer>
        <el-button @click="exportDlg = false">取消</el-button>
        <el-button type="primary" :loading="exporting" @click="confirmExport">生成</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { QuestionFilled } from '@element-plus/icons-vue'
import {
  exportRisk,
  queryRisk,
  type RiskGroup,
  type RiskSummary,
  type RiskVuln,
} from '@/api/risk'
import { downloadExportReport } from '@/api/report'
import ExportFormatField from '@/components/report/ExportFormatField.vue'

const rowSize = 20
const router = useRouter()
const draft = ref('')
const applied = ref('')
const searched = ref(false)
const loading = ref(false)
const exporting = ref(false)
const exportDlg = ref(false)
const exportFormats = ref<string[]>(['xlsx'])
const tab = ref<'app' | 'project'>('app')
const page = ref(1)
const total = ref(0)
const level = ref<'APP' | 'PROJECT' | 'SYSTEM' | 'MODULE' | 'VULN'>('APP')
const summary = ref<RiskSummary>({
  systems: 0,
  projects: 0,
  modules: 0,
  total: 0,
  closed: 0,
  open: 0,
  falsePositive: 0,
  accepted: 0,
  whitelist: 0,
  baseline: 0,
})
const groups = ref<RiskGroup[]>([])
const vulns = ref<RiskVuln[]>([])
const path = ref<{
  projectKey?: string
  projectName?: string
  systemKey?: string
  systemName?: string
  moduleKey?: string
  moduleName?: string
}>({})

const atRoot = computed(() => level.value === 'APP' || level.value === 'PROJECT')
const nameLabel = computed(() => {
  if (level.value === 'PROJECT') return '项目'
  if (level.value === 'SYSTEM') return '系统'
  if (level.value === 'MODULE') return '模块'
  return '应用系统'
})
const childLabel = computed(() => {
  if (level.value === 'PROJECT') return '系统'
  if (level.value === 'MODULE') return '漏洞'
  return '模块'
})
const exportScope = computed(() => {
  const names = [path.value.projectName, path.value.systemName, path.value.moduleName].filter(Boolean)
  if (!names.length) return '本次查询的全部结果'
  const head = tab.value === 'app' ? '应用系统' : '项目'
  return [head, ...names].join(' / ')
})

function openExport() {
  exportFormats.value = ['xlsx']
  exportDlg.value = true
}

async function confirmExport() {
  if (!exportFormats.value.length) {
    ElMessage.warning('请至少选择一种导出格式')
    return
  }
  exporting.value = true
  try {
    const { data } = await exportRisk({
      lines: applied.value,
      view: tab.value === 'app' ? 'APP' : 'PROJECT',
      projectKey: path.value.projectKey,
      systemKey: path.value.systemKey,
      moduleKey: path.value.moduleKey,
      page: 0,
      size: rowSize,
      formats: exportFormats.value.slice(),
    })
    await downloadExportReport(data.id, data.downloadName)
    exportDlg.value = false
    ElMessage.success('已生成报告')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    exporting.value = false
  }
}

async function search() {
  if (!draft.value.trim()) {
    ElMessage.warning('请填写编号或组件')
    return
  }
  applied.value = draft.value
  searched.value = true
  path.value = {}
  page.value = 1
  await load()
}

function onTab() {
  path.value = {}
  page.value = 1
  if (searched.value) load()
}

function backToRoot() {
  path.value = {}
  page.value = 1
  load()
}

function backToProject() {
  path.value = { projectKey: path.value.projectKey, projectName: path.value.projectName }
  page.value = 1
  load()
}

function backToSystem() {
  path.value = {
    projectKey: path.value.projectKey,
    projectName: path.value.projectName,
    systemKey: path.value.systemKey,
    systemName: path.value.systemName,
  }
  page.value = 1
  load()
}

function openGroup(row: RiskGroup) {
  if (level.value === 'PROJECT') {
    path.value = { projectKey: row.key, projectName: row.name }
  } else if (level.value === 'APP' || level.value === 'SYSTEM') {
    path.value = { ...path.value, systemKey: row.key, systemName: row.name, moduleKey: undefined, moduleName: undefined }
  } else if (level.value === 'MODULE') {
    path.value = { ...path.value, moduleKey: row.key, moduleName: row.name }
  }
  page.value = 1
  load()
}

function onPage(next: number) {
  page.value = next
  load()
}

async function load() {
  loading.value = true
  try {
    const { data } = await queryRisk({
      lines: applied.value,
      view: tab.value === 'app' ? 'APP' : 'PROJECT',
      projectKey: path.value.projectKey,
      systemKey: path.value.systemKey,
      moduleKey: path.value.moduleKey,
      page: page.value - 1,
      size: rowSize,
    })
    summary.value = data.summary
    level.value = data.level
    total.value = data.totalElements || 0
    if (data.level === 'VULN') {
      groups.value = []
      vulns.value = data.rows as RiskVuln[]
    } else {
      vulns.value = []
      groups.value = data.rows as RiskGroup[]
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function openVuln(id: number) {
  const href = router.resolve({ name: 'vuln-detail', params: { id } }).href
  window.open(href, '_blank')
}
</script>

<style scoped>
.title-with-help {
  display: flex;
  align-items: center;
  gap: 6px;
}
.help-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0;
  border: none;
  background: transparent;
  color: var(--muted);
  cursor: help;
}
.help-btn:hover {
  color: var(--el-color-primary);
}
.help-pop p {
  margin: 0;
  font-size: 13px;
  line-height: 1.55;
}
.query {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  max-width: 760px;
  margin-bottom: 16px;
}
.query .el-input {
  flex: 1;
}
.summary-cards {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 8px;
}
.page-body :deep(.el-tabs__header) {
  margin-bottom: 0;
}
.sum-card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 12px;
  text-align: center;
  background: var(--bg-elevated);
}
.sum-num {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.1;
  color: var(--text);
}
.sum-label {
  margin-top: 6px;
  font-size: 13px;
  color: var(--muted);
}
.crumb {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  margin: 16px 0 12px;
  font-size: 14px;
}
.crumb-spacer {
  flex: 1;
}
.crumb button {
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--el-color-primary);
  font: inherit;
  cursor: pointer;
}
.crumb button.current,
.crumb .current {
  color: var(--text);
  font-weight: 650;
  cursor: default;
}
.sep {
  color: var(--muted);
}
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
:deep(.name-link) {
  text-decoration: underline;
}
</style>
