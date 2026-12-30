<template>
  <div class="page">
    <div class="page-topbar">
      <div class="title-with-help">
        <h1>漏洞战役</h1>
        <el-popover placement="bottom-start" :width="360" trigger="hover">
          <template #reference>
            <button type="button" class="help-btn" aria-label="战役说明">
              <el-icon :size="16"><QuestionFilled /></el-icon>
            </button>
          </template>
          <div class="help-pop">
            <p>把同一编号或同一组件的未关闭漏洞放进一次限期整治。同一个模块的漏洞汇聚成一张工单。</p>
          </div>
        </el-popover>
      </div>
      <div class="toolbar-actions">
        <el-button v-if="can('vuln.campaign.manage')" type="primary" @click="openCreate">新建战役</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="summary-cards">
      <div class="sum-card">
        <div class="sum-num">{{ summary.campaigns }}</div>
        <div class="sum-label">总战役数</div>
      </div>
      <div class="sum-card">
        <div class="sum-num open">{{ summary.open }}</div>
        <div class="sum-label">进行中</div>
      </div>
      <div class="sum-card">
        <div class="sum-num done">{{ summary.closed }}</div>
        <div class="sum-label">已结束</div>
      </div>
      <div class="sum-card">
        <div class="sum-num">{{ summary.progressPercent }}%</div>
        <div class="sum-label">漏洞总体进度 {{ summary.vulnClosed }}/{{ summary.vulnTotal }}</div>
      </div>
    </div>
    <div class="page-body">
      <el-table v-loading="loading" :data="rows" @row-click="openDetail">
        <el-table-column label="名称" min-width="220" show-overflow-tooltip>
          <template #default="{ row }">
            <el-button class="name-link" link type="primary" @click.stop="openDetail(row)">{{ row.name }}</el-button>
          </template>
        </el-table-column>
        <el-table-column label="归类" min-width="220" show-overflow-tooltip>
          <template #default="{ row }">{{ groupLabel(row.groupType) }} · {{ row.groupKey }}</template>
        </el-table-column>
        <el-table-column prop="deadline" label="截止日期" width="120" />
        <el-table-column label="进度" width="140">
          <template #default="{ row }">{{ row.openCount }} 未关 / {{ row.total }}</template>
        </el-table-column>
        <el-table-column label="超期" width="80">
          <template #default="{ row }">
            <span :class="{ overdue: row.overdueCount > 0 }">{{ row.overdueCount }}</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">{{ row.status === 'OPEN' ? '进行中' : '已结束' }}</template>
        </el-table-column>
      </el-table>
      <div class="pager">
        <el-pagination
          background
          layout="total, prev, pager, next"
          :total="total"
          :page-size="size"
          :current-page="page + 1"
          @current-change="onPage"
        />
      </div>
    </div>

    <el-dialog v-model="creating" title="新建战役" width="560px" destroy-on-close>
      <el-form label-width="96px">
        <el-form-item label="名称">
          <el-input v-model="form.name" placeholder="不填则按归类自动生成" />
        </el-form-item>
        <el-form-item label="归类">
          <el-select v-model="form.groupType" style="width: 100%">
            <el-option label="CVE" value="CVE" />
            <el-option label="CNVD" value="CNVD" />
            <el-option label="CNNVD" value="CNNVD" />
            <el-option label="监管编号" value="REG" />
            <el-option label="组件和修复版本" value="COMPONENT" />
          </el-select>
        </el-form-item>
        <el-form-item :label="linesLabel">
          <el-input
            v-model="form.lines"
            type="textarea"
            :rows="5"
            :placeholder="linesPlaceholder"
          />
        </el-form-item>
        <el-form-item label="截止日期">
          <el-date-picker v-model="form.deadline" type="date" value-format="YYYY-MM-DD" placeholder="选择日期" />
        </el-form-item>
        <el-form-item label="白名单">
          <el-checkbox v-model="form.includeWhitelisted">把已加白的漏洞也纳入</el-checkbox>
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <p v-if="previewText" class="preview">{{ previewText }}</p>
      <template #footer>
        <el-button @click="creating = false">取消</el-button>
        <el-button :loading="previewing" @click="onPreview">预览</el-button>
        <el-button type="primary" :loading="saving" @click="onCreate">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { QuestionFilled } from '@element-plus/icons-vue'
import { usePermission } from '@/composables/usePermission'
import {
  campaignSummary,
  createCampaign,
  listCampaigns,
  previewCampaign,
  type CampaignQuery,
  type CampaignSummary,
  type VulnCampaign,
} from '@/api/campaign'

const { can } = usePermission()
const router = useRouter()
const loading = ref(false)
const rows = ref<VulnCampaign[]>([])
const summary = ref<CampaignSummary>({
  campaigns: 0,
  open: 0,
  closed: 0,
  vulnTotal: 0,
  vulnClosed: 0,
  progressPercent: 0,
})
const total = ref(0)
const page = ref(0)
const size = 20
const creating = ref(false)
const previewing = ref(false)
const saving = ref(false)
const previewText = ref('')
const form = reactive({
  name: '',
  groupType: 'CVE',
  lines: '',
  deadline: '',
  description: '',
  includeWhitelisted: false,
})

function groupLabel(type: string) {
  if (type === 'COMPONENT') return '组件'
  if (type === 'REG') return '监管编号'
  if (type === 'MIXED') return '多个编号'
  return type
}

const linesLabel = computed(() => {
  if (form.groupType === 'COMPONENT') return '组件'
  if (form.groupType === 'REG') return '监管编号'
  return '编号'
})

const linesPlaceholder = computed(() => {
  if (form.groupType === 'COMPONENT') {
    return '每行一个。修复版本写在竖线后，例如 log4j-core|2.17.1'
  }
  if (form.groupType === 'REG') {
    return '每行一个监管编号，可填多个。纳入已关联到这些台账的资产漏洞。'
  }
  return '每行一个，可填多个。带 CVE、CNVD、CNNVD 前缀的会自动识别。\nCVE-2024-1234\nCNVD-2024-00001'
})

function payload(): CampaignQuery {
  const lines = form.lines.trim()
  const groupKeys = lines
    .split(/[\n,，;；]+/)
    .map((line) => line.trim())
    .filter(Boolean)
  return {
    name: form.name || undefined,
    groupType: form.groupType,
    groupKey: lines || undefined,
    groupKeys,
    deadline: form.deadline || undefined,
    description: form.description || undefined,
    includeWhitelisted: form.includeWhitelisted,
  }
}

async function load() {
  loading.value = true
  try {
    const [{ data }, summaryRes] = await Promise.all([
      listCampaigns(page.value, size),
      campaignSummary(),
    ])
    rows.value = data.content || []
    total.value = data.totalElements || 0
    summary.value = summaryRes.data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function onPage(next: number) {
  page.value = next - 1
  load()
}

function openDetail(row: VulnCampaign) {
  router.push(`/vulnerabilities/campaigns/${row.id}`)
}

function openCreate() {
  previewText.value = ''
  creating.value = true
}

async function onPreview() {
  previewing.value = true
  try {
    const { data } = await previewCampaign(payload())
    const extra = data.regWithoutHits
      ? ` ${data.regWithoutHits} 个监管编号没有关联到资产漏洞。`
      : ''
    previewText.value = `按 ${data.keyCount || 0} 个编号匹配，可纳入 ${data.total} 条。同一模块合并为一张工单，将新建 ${data.willCreateWorkOrder} 张，已有工单 ${data.alreadyHasWorkOrder} 条。另有 ${data.skippedInOtherCampaign} 条已在其他进行中的战役里。${extra}`
  } catch (e) {
    previewText.value = ''
    ElMessage.error((e as Error).message)
  } finally {
    previewing.value = false
  }
}

async function onCreate() {
  saving.value = true
  try {
    const { data } = await createCampaign(payload())
    ElMessage.success(`已创建，纳入 ${data.total} 条，新建工单 ${data.createdWorkOrders || 0} 张`)
    creating.value = false
    router.push(`/vulnerabilities/campaigns/${data.id}`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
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
  margin-bottom: 16px;
}
.page-topbar h1 {
  margin: 0;
  font-size: 20px;
}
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
  color: var(--el-text-color-secondary);
  cursor: help;
}
.help-btn:hover {
  color: var(--el-color-primary);
}
.help-pop p {
  margin: 0;
  font-size: 13px;
  line-height: 1.55;
  color: var(--el-text-color-regular);
}
.toolbar-actions {
  display: flex;
  gap: 8px;
}
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.overdue {
  color: var(--el-color-danger);
  font-weight: 600;
}
:deep(.name-link) {
  text-decoration: underline;
}
.preview {
  margin: 0;
  color: var(--el-text-color-regular);
  line-height: 1.6;
}
.summary-cards {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.sum-card {
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 8px;
  padding: 16px 12px;
  text-align: center;
  background: var(--el-bg-color);
}
.sum-num {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.1;
}
.sum-num.open {
  color: var(--el-color-warning);
}
.sum-num.done {
  color: var(--el-color-success);
}
.sum-label {
  margin-top: 6px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
