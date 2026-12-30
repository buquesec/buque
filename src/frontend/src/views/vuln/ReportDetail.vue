<template>
  <div class="page">
    <div class="page-topbar">
      <div class="detail-topbar-left">
        <el-button class="back-btn" text @click="$router.push('/vulnerabilities/reports')">
          ← 返回报告列表
        </el-button>
        <h1 style="margin: 0; font-size: 18px">{{ report?.title || '整改报告详情' }}</h1>
      </div>
      <el-button @click="load">刷新</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card v-if="report" shadow="never" class="proto-card" style="margin-bottom: 12px">
        <el-descriptions :column="2" border label-width="120px">
          <el-descriptions-item label="报告号">{{ report.reportNo }}</el-descriptions-item>
          <el-descriptions-item label="状态">{{ report.status === 'OPEN' ? '进行中' : '已关闭' }}</el-descriptions-item>
          <el-descriptions-item label="系统模块">{{ report.appSubsystemName || '-' }}</el-descriptions-item>
          <el-descriptions-item label="应用系统">{{ report.appSystemName || '-' }}</el-descriptions-item>
          <el-descriptions-item label="发起方式">
            {{ report.launchMode === 'FILTER' ? '按筛选结果' : '按勾选' }}
          </el-descriptions-item>
          <el-descriptions-item label="负责人">{{ report.assigneeName || '-' }}</el-descriptions-item>
          <el-descriptions-item label="关联工单">
            <el-button
              v-if="report.workOrderId"
              link
              type="primary"
              @click="$router.push(`/work-orders/${report.workOrderId}`)"
            >
              {{ report.ticketNo || ('#' + report.workOrderId) }}
            </el-button>
            <span v-else>-</span>
          </el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ formatDateTime(report.createdAt) }}</el-descriptions-item>
          <el-descriptions-item label="汇总">
            合计 {{ report.totalCount }}，成功 {{ report.successCount }}，跳过 {{ report.skippedCount }}
          </el-descriptions-item>
          <el-descriptions-item label="备注" :span="2">{{ report.remark || '-' }}</el-descriptions-item>
        </el-descriptions>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <h3 style="margin: 0 0 12px; font-size: 15px">明细</h3>
        <el-table :data="report?.items || []" stripe>
          <el-table-column prop="vulnId" label="漏洞 ID" width="100" />
          <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
          <el-table-column prop="severityLevel" label="级别" width="90">
            <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
          </el-table-column>
          <el-table-column prop="dispositionStatus" label="处置状态" width="110">
            <template #default="{ row }">{{ statusLabel(row.dispositionStatus) }}</template>
          </el-table-column>
          <el-table-column prop="itemStatus" label="纳入结果" width="100">
            <template #default="{ row }">
              {{ row.itemStatus === 'INCLUDED' ? '已纳入' : '已跳过' }}
            </template>
          </el-table-column>
          <el-table-column prop="skipReason" label="跳过原因" min-width="140" show-overflow-tooltip />
          <el-table-column label="操作" width="64" fixed="right">
            <template #default="{ row }">
              <RowOp tip="漏洞" :icon="View" @click="$router.push(`/vulnerabilities/${row.vulnId}`)" />
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { View } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import { getRemediationReport, type RemReportDetail } from '@/api/vuln'
import { formatDateTime } from '@/utils/datetime'
import { severityLabel } from '@/utils/severity'

const route = useRoute()
const id = computed(() => Number(route.params.id))
const report = ref<RemReportDetail | null>(null)
const loading = ref(false)

const statusMap: Record<string, string> = {
  PENDING: '未处置',
  IN_PROGRESS: '处置中',
  FIXED: '已修复',
  CLOSED: '已关闭',
}

function statusLabel(code?: string) {
  if (!code) return '-'
  return statusMap[code] || code
}

async function load() {
  if (!id.value) return
  loading.value = true
  try {
    const { data } = await getRemediationReport(id.value)
    report.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

onMounted(load)
watch(id, load)
</script>

<style scoped>
.detail-topbar-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
  flex: 1;
}
.back-btn {
  color: var(--muted);
}
</style>
