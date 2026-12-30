<template>
  <div class="page">
    <div class="page-topbar">
      <div class="detail-topbar-left">
        <el-button class="back-btn" text @click="$router.push('/work-orders/todos')">← 返回待办</el-button>
        <h1 style="margin: 0; font-size: 18px">{{ wo?.ticketNo || '工单详情' }}</h1>
      </div>
      <el-button @click="load">刷新</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card v-if="wo" shadow="never" class="proto-card" style="margin-bottom: 12px">
        <el-descriptions :column="2" border label-width="120px">
          <el-descriptions-item label="工单号">{{ wo.ticketNo }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            {{ wo.status === 'ACTIVE' ? '进行中' : '已结束' }}
            <el-tag v-if="wo.suspended" type="warning" size="small" effect="plain" style="margin-left: 8px">挂起</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="标题" :span="2">{{ wo.title }}</el-descriptions-item>
          <el-descriptions-item label="当前阶段">{{ wo.currentStageName || wo.currentStageCode }}</el-descriptions-item>
          <el-descriptions-item label="处置状态">
            <HandlerProcessPopover
              :logs="wo.handlerLogs"
              :current-handler-name="wo.currentHandlerName || wo.assigneeName"
              :process-handlers="wo.processHandlers"
            >
              <el-tag size="small" effect="plain">{{ statusLabel(wo.dispositionStatus) }}</el-tag>
            </HandlerProcessPopover>
          </el-descriptions-item>
          <el-descriptions-item label="当前处理人">
            <HandlerProcessPopover
              :logs="wo.handlerLogs"
              :current-handler-name="wo.currentHandlerName || wo.assigneeName"
              :process-handlers="wo.processHandlers"
            >
              <el-tag type="primary" effect="plain">{{ wo.currentHandlerName || wo.assigneeName || '-' }}</el-tag>
            </HandlerProcessPopover>
          </el-descriptions-item>
          <el-descriptions-item v-if="wo.suspended || wo.suspendExtendedDays" label="挂起" :span="2">
            <span v-if="wo.suspended">挂起中。{{ wo.resumePlan === 'TBD' ? '预计恢复日待定' : '预计恢复日 ' + wo.resumeDueOn }}。备注：{{ wo.suspendRemark }}</span>
            <span v-if="wo.suspendExtendedDays"> 已因挂起顺延 {{ wo.suspendExtendedDays }} 天，原处置日期保留在各漏洞上。</span>
          </el-descriptions-item>
          <el-descriptions-item label="漏洞数">
            {{ itemCountDisplay }}
            <el-tag v-if="itemChange?.willSplit" size="small" type="warning" effect="plain" style="margin-left: 8px">
              通过后将拆单
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item v-if="wo.splitFromTicketNo" label="拆自工单">
            <el-button link type="primary" @click="$router.push(`/work-orders/${wo.splitFromWorkOrderId}`)">
              {{ wo.splitFromTicketNo }}
            </el-button>
          </el-descriptions-item>
          <el-descriptions-item label="漏洞整改清单" :span="2">
            <el-button
              type="primary"
              link
              :loading="reportDownloading"
              @click="downloadReport"
            >下载漏洞整改清单（xlsx）</el-button>
          </el-descriptions-item>
        </el-descriptions>
      </el-card>

      <el-card v-if="wo" shadow="never" class="proto-card detail-card">
        <el-tabs v-model="activeTab" class="detail-tabs">
          <el-tab-pane label="办理" name="handle">
      <el-card v-if="wo && pendingAppr" shadow="never" class="proto-card" style="margin-bottom: 12px">
        <h3 style="margin: 0 0 12px; font-size: 15px">待审批</h3>
        <p style="margin: 0 0 8px; color: var(--muted)">
          {{ pendingAppr.fromStage }} → {{ pendingAppr.toStage }}
          <span v-if="pendingAppr.approverNames?.length"> · 审批人：{{ pendingAppr.approverNames.join('、') }}</span>
          <span v-if="pendingAppr.countersignNames?.length"> · 加签：{{ pendingAppr.countersignNames.join('、') }}（须全部同意）</span>
        </p>
        <p v-if="pendingAppr.remark" style="margin: 0 0 12px">申请备注：{{ pendingAppr.remark }}</p>
        <el-alert
          v-if="itemChange?.summary"
          :type="itemChange.willSplit || itemChange.countChanged ? 'warning' : 'info'"
          :closable="false"
          :title="itemChange.summary"
          style="margin-bottom: 12px"
        />
        <div v-if="itemChange?.willSplit" class="split-preview">
          <span>本单保留 <strong>{{ itemChange.afterCount }}</strong> 条</span>
          <span>拆出续修 <strong>{{ itemChange.defer }}</strong> 条</span>
          <span v-if="itemChange.closeNow">本单关闭 <strong>{{ itemChange.closeNow }}</strong> 条</span>
        </div>
        <div v-if="wo.canApprove" class="action-row">
          <el-input v-model="decisionRemark" placeholder="审批意见（可选）" style="max-width: 360px" />
          <el-button type="primary" :loading="acting" @click="doApprove">通过</el-button>
          <el-button type="danger" plain :loading="acting" @click="doReject">驳回</el-button>
          <el-button v-if="wo.canCountersign" @click="openCountersign">加签</el-button>
        </div>
        <el-alert v-else type="info" :closable="false" title="等待审批人处理" />
        <div v-if="wo.canCountersign && !wo.canApprove" class="action-row" style="margin-top: 12px">
          <el-button @click="openCountersign">加签</el-button>
        </div>
      </el-card>

      <el-card v-if="wo?.items?.length" shadow="never" class="proto-card inner-card" style="margin-bottom: 12px">
        <h3 style="margin: 0 0 8px; font-size: 15px">漏洞子项（{{ wo.items.length }}）</h3>
        <el-table :data="wo.items" stripe size="small">
          <el-table-column prop="vulnerabilityId" label="ID" width="80" />
          <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
          <el-table-column label="级别" width="80">
            <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
          </el-table-column>
          <el-table-column label="处置状态" width="100">
            <template #default="{ row }">{{ statusLabel(row.dispositionStatus) }}</template>
          </el-table-column>
          <el-table-column label="本次结论" min-width="220">
            <template #default="{ row }">
              <el-select
                v-if="row.active !== false && row.id && wo.canEditItems"
                v-model="row.outcome"
                size="small"
                style="width: 100%"
              >
                <el-option
                  v-for="opt in outcomeOptions"
                  :key="opt.value"
                  :label="opt.label"
                  :value="opt.value"
                />
              </el-select>
              <span v-else>
                {{ itemOutcomeDisplay(row) }}
                <el-tag
                  v-if="pendingAppr && row.active !== false && row.outcome === 'DEFER'"
                  size="small"
                  type="warning"
                  effect="plain"
                  style="margin-left: 6px"
                >通过后拆出</el-tag>
              </span>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="92" fixed="right">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="详情" :icon="View" @click="$router.push(`/vulnerabilities/${row.vulnerabilityId}`)" />
                <RowOp
                  :tip="row.splitToWorkOrderId ? (row.splitToTicketNo || '后续工单') : '没有后续工单'"
                  :icon="Right"
                  :disabled="!row.splitToWorkOrderId"
                  @click="$router.push(`/work-orders/${row.splitToWorkOrderId}`)"
                />
              </div>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="wo.canEditItems" class="action-row" style="margin-top: 12px">
          <el-button :loading="acting" @click="doApplyOutcomes">应用子项结论</el-button>
        </div>
      </el-card>

      <el-card v-if="wo && (wo.attachments?.length || wo.canUploadAttachment)" shadow="never" class="proto-card" style="margin-bottom: 12px">
        <h3 style="margin: 0 0 8px; font-size: 15px">流转附件</h3>
        <p class="attach-hint">{{ attachHint }}</p>
        <el-upload
          v-if="wo.canUploadAttachment"
          :show-file-list="false"
          :http-request="onUploadAttach"
          multiple
          accept=".pdf,.png,.jpg,.jpeg,.gif,.webp,.doc,.docx,.xls,.xlsx,.txt,.log,.zip,.7z,.rar"
        >
          <el-button :loading="attaching">上传附件</el-button>
        </el-upload>
        <el-empty v-if="!wo.attachments?.length" description="尚未上传附件" :image-size="48" />
        <ul v-else class="attach-list">
          <li v-for="a in wo.attachments" :key="a.id">
            <button class="attach-name" type="button" @click="onDownloadAttach(a)">{{ a.fileName }}</button>
            <span class="muted">{{ formatSize(a.fileSize) }} · {{ a.stageName || a.stageCode || '-' }} · {{ a.uploadedByName || '-' }}</span>
            <el-button
              v-if="wo.canUploadAttachment"
              link
              type="danger"
              @click="onDeleteAttach(a)"
            >删除</el-button>
          </li>
        </ul>
      </el-card>

      <el-card v-if="wo && wo.status === 'ACTIVE' && !pendingAppr" shadow="never" class="proto-card" style="margin-bottom: 12px">
        <h3 style="margin: 0 0 12px; font-size: 15px">办理</h3>
        <el-alert
          v-if="wo.suspended"
          type="warning"
          :closable="false"
          show-icon
          title="工单已挂起"
          description="恢复后按挂起天数顺延处置时限，原处置日期仍保留。"
          style="margin-bottom: 12px"
        />
        <div class="action-row" style="margin-bottom: 12px">
          <el-input v-model="remark" type="textarea" :rows="2" placeholder="备注" style="max-width: 480px" />
        </div>
        <div class="action-row">
          <template v-if="!wo.suspended && wo.availableTransitions?.length">
            <el-button
              v-for="t in wo.availableTransitions"
              :key="t.to"
              :type="t.type === 'BACKWARD' || t.type === 'ABNORMAL' ? 'warning' : 'primary'"
              :loading="acting"
              @click="doTransition(t)"
            >
              {{ transitionLabel(t) }}
              <span v-if="t.approvalRequired">（需审批）</span>
            </el-button>
          </template>
          <el-empty
            v-else-if="!wo.suspended"
            :description="wo.nextActions?.length ? '当前角色无权推进' : '当前阶段未配置后续流转'"
            :image-size="48"
          />
          <el-button v-if="wo.canReassign" @click="reassignOpen = true">转派</el-button>
          <el-button v-if="wo.canSuspend" @click="openSuspend">挂起</el-button>
          <el-button v-if="wo.canCountersign && countersignTransitions.length" @click="openCountersign">加签</el-button>
          <el-button v-if="wo.canResume" type="primary" :loading="acting" @click="doResume">恢复</el-button>
        </div>
      </el-card>

      <el-card v-if="wo?.approvals?.length" shadow="never" class="proto-card">
        <h3 style="margin: 0 0 12px; font-size: 15px">审批记录</h3>
        <el-table :data="wo.approvals" stripe size="small">
          <el-table-column label="流转" min-width="160">
            <template #default="{ row }">{{ row.fromStage }} → {{ row.toStage }}</template>
          </el-table-column>
          <el-table-column prop="status" label="结果" width="100" />
          <el-table-column prop="decidedByName" label="处理人" width="120" />
          <el-table-column label="时间" width="170">
            <template #default="{ row }">{{ formatDateTime(row.decidedAt || row.createdAt) }}</template>
          </el-table-column>
          <el-table-column prop="decisionRemark" label="意见" min-width="140" show-overflow-tooltip />
        </el-table>
      </el-card>
          </el-tab-pane>

          <el-tab-pane label="流程图与处理进度" name="flow">
            <WorkflowProgressCard
              :workflow-name="wo.workflowName"
              :version-no="wo.workflowVersionNo"
              :current-stage-name="wo.currentStageName || wo.currentStageCode"
              :current-handler-name="wo.currentHandlerName || wo.assigneeName"
              :pending="!!pendingAppr"
              :ended="wo.status !== 'ACTIVE'"
              :stages="wo.flowStages"
              :next-actions="wo.nextActions"
              :logs="wo.handlerLogs"
            />
          </el-tab-pane>
        </el-tabs>
      </el-card>
    </div>

    <el-dialog v-model="reassignOpen" title="转派工单" width="420px">
      <el-form label-width="80px">
        <el-form-item label="新负责人">
          <el-select v-model="reassignUserId" filterable placeholder="选择用户" style="width: 100%">
            <el-option
              v-for="u in users"
              :key="u.id"
                  :label="formatUserLabel(u)"
              :value="u.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="reassignRemark" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="reassignOpen = false">取消</el-button>
        <el-button type="primary" :loading="acting" @click="doReassign">确定</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="countersignOpen" title="加签" width="480px">
      <el-form label-width="110px">
        <el-form-item v-if="!pendingAppr" label="通过后进入" required>
          <el-select v-model="countersignTo" placeholder="选择下一步" style="width: 100%">
            <el-option
              v-for="t in countersignTransitions"
              :key="t.to"
              :label="transitionLabel(t)"
              :value="t.to"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="加签人" required>
          <el-select v-model="countersignUserIds" multiple filterable placeholder="选择加签人" style="width: 100%">
            <el-option
              v-for="u in countersignCandidates"
              :key="u.id"
              :label="formatUserLabel(u)"
              :value="u.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="备注" required>
          <el-input v-model="countersignRemark" type="textarea" :rows="3" placeholder="说明为什么加签" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="countersignOpen = false">取消</el-button>
        <el-button type="primary" :loading="acting" @click="doCountersign">确定</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="suspendOpen" title="挂起工单" width="460px">
      <el-form label-width="110px">
        <el-form-item label="备注" required>
          <el-input v-model="suspendRemark" type="textarea" :rows="3" placeholder="说明为什么挂起" />
        </el-form-item>
        <el-form-item label="预计恢复" required>
          <el-radio-group v-model="resumePlan">
            <el-radio value="DATE">指定日期</el-radio>
            <el-radio value="TBD">待定</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="resumePlan === 'DATE'" label="恢复日" required>
          <el-date-picker v-model="resumeDueOn" type="date" value-format="YYYY-MM-DD" placeholder="选择日期" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="suspendOpen = false">取消</el-button>
        <el-button type="primary" :loading="acting" @click="doSuspend">确定</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox, type UploadRequestOptions } from 'element-plus'
import { Right, View } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  applyWorkOrderItemOutcomes,
  approveWorkOrder,
  deleteWorkOrderAttachment,
  downloadWorkOrderAttachment,
  downloadWorkOrderVulnReport,
  getWorkOrder,
  reassignWorkOrder,
  rejectWorkOrder,
  resumeWorkOrder,
  countersignWorkOrder,
  suspendWorkOrder,
  transitionWorkOrder,
  uploadWorkOrderAttachment,
  type WorkOrderAttachment,
  type WorkOrderDetail,
  type WorkOrderItemOutcome,
  type WorkOrderItemRow,
  type WorkOrderTransition,
} from '@/api/workOrder'
import { listUsers, type SysUser } from '@/api/system'
import { formatDateTime } from '@/utils/datetime'
import { severityLabel } from '@/utils/severity'
import { formatUserLabel } from '@/utils/user'
import { useUserStore } from '@/stores/user'
import HandlerProcessPopover from '@/components/vuln/HandlerProcessPopover.vue'
import WorkflowProgressCard from '@/components/vuln/WorkflowProgressCard.vue'

const route = useRoute()
const router = useRouter()
const userStore = useUserStore()
const id = computed(() => Number(route.params.id))
const wo = ref<WorkOrderDetail | null>(null)
const loading = ref(false)
const acting = ref(false)
const remark = ref('')
const decisionRemark = ref('')
const reassignOpen = ref(false)
const reassignUserId = ref<number | undefined>()
const reassignRemark = ref('')
const suspendOpen = ref(false)
const suspendRemark = ref('')
const resumePlan = ref<'DATE' | 'TBD'>('DATE')
const resumeDueOn = ref('')
const countersignOpen = ref(false)
const countersignRemark = ref('')
const countersignTo = ref('')
const countersignUserIds = ref<number[]>([])
const users = ref<SysUser[]>([])
const reportDownloading = ref(false)
const attaching = ref(false)
const activeTab = ref('handle')

const attachHint = computed(() => {
  const reqs = (wo.value?.availableTransitions || []).map((t) => t.attachmentRequired)
  if (reqs.some((r) => r === 'REQUIRED')) return '当前可执行流转中有「必须上传附件」的边，请先上传后再推进。'
  if (reqs.some((r) => r === 'OPTIONAL')) return '当前流转附件为可选，可上传修复证明、截图等。'
  if (wo.value?.allowTransitionAttachment === false) return '该流程未开启流转附件。'
  return '可上传修复证明、截图等，随当前阶段保存。'
})

const outcomeOptions = [
  { value: 'FOLLOW', label: '随工单推进' },
  { value: 'DEFER', label: '未完成，拆出续修' },
  { value: 'CLOSE_NOW', label: '本单关闭·已修复' },
  { value: 'FALSE_POSITIVE', label: '本单关闭·误报' },
  { value: 'ACCEPTED', label: '本单关闭·风险接受' },
]

const outcomeLabelMap: Record<string, string> = Object.fromEntries(
  outcomeOptions.map((o) => [o.value, o.label]),
)

function itemOutcomeDisplay(row: WorkOrderItemRow) {
  if (row.splitToTicketNo || row.splitToWorkOrderId) {
    return `已拆至 ${row.splitToTicketNo || '后续工单'}`
  }
  if (row.active === false) {
    return outcomeLabelMap[row.outcome || ''] || '已关闭'
  }
  return outcomeLabelMap[row.outcome || 'FOLLOW'] || '随工单推进'
}

function collectItemOutcomes(): WorkOrderItemOutcome[] {
  return (wo.value?.items || [])
    .filter((i) => i.active !== false && i.id)
    .map((i) => ({ itemId: i.id as number, outcome: i.outcome || 'FOLLOW' }))
}

function outcomeCounts() {
  const items = collectItemOutcomes()
  const follow = items.filter((i) => i.outcome === 'FOLLOW').length
  const defer = items.filter((i) => i.outcome === 'DEFER').length
  const fp = items.filter((i) => i.outcome === 'FALSE_POSITIVE').length
  const closeNow = items.length - follow - defer
  return { total: items.length, follow, defer, closeNow, fp }
}

function countsConfirmText(forward: boolean) {
  const { total, follow, defer, closeNow, fp } = outcomeCounts()
  if (!total) return ''
  const parts = [`${follow} 条随工单推进`]
  if (forward && defer) parts.push(`${defer} 条拆出续修`)
  if (!forward && defer) parts.push(`${defer} 条未完成（随单回退）`)
  if (closeNow) parts.push(`${closeNow} 条本单关闭`)
  if (fp) parts.push(`${fp} 条误报须审批`)
  return `本次：${parts.join(' / ')}。`
}

async function maybeOpenSplit(data: WorkOrderDetail) {
  if (!data.splitToWorkOrderId) return
  try {
    await ElMessageBox.confirm(
      `已拆出后续工单 ${data.splitToTicketNo || data.splitToWorkOrderId}，是否打开？`,
      '拆单完成',
      { type: 'success', confirmButtonText: '打开后续工单', cancelButtonText: '留在本单' },
    )
    await router.push(`/work-orders/${data.splitToWorkOrderId}`)
  } catch {
    /* stay */
  }
}

const statusMap: Record<string, string> = {
  PENDING: '未处置',
  IN_PROGRESS: '处置中',
  FIXED: '已修复',
  CLOSED: '已关闭',
}

const pendingAppr = computed(() => {
  const p = wo.value?.pendingApproval
  if (!p || typeof p === 'boolean') return null
  return p
})

const countersignTransitions = computed(() =>
  (wo.value?.availableTransitions || []).filter((t) => !t.approvalRequired),
)

const countersignCandidates = computed(() => {
  const blocked = new Set<number>()
  const me = userStore.currentUser?.id
  if (me) blocked.add(me)
  for (const uid of pendingAppr.value?.approverUserIds || []) blocked.add(uid)
  return users.value.filter((u) => !blocked.has(u.id))
})

const itemChange = computed(() => {
  return pendingAppr.value?.itemChange || wo.value?.itemChangePreview || null
})

const itemCountDisplay = computed(() => {
  const ch = itemChange.value
  if (ch?.countChanged) return `${ch.currentCount} → ${ch.afterCount}`
  return String(wo.value?.itemCount ?? wo.value?.items?.length ?? 1)
})

function statusLabel(code?: string) {
  if (!code) return '-'
  return statusMap[code] || code
}

function transitionLabel(t: WorkOrderTransition) {
  const name = t.toName || t.to
  if (t.type === 'BACKWARD') return `回退至「${name}」`
  if (t.type === 'ABNORMAL') return `异常结束「${name}」`
  return `推进至「${name}」`
}

async function load() {
  if (!id.value) return
  loading.value = true
  try {
    const { data } = await getWorkOrder(id.value)
    wo.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function formatSize(n?: number) {
  if (n == null) return '-'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

async function onUploadAttach(opt: UploadRequestOptions) {
  if (!wo.value) return
  attaching.value = true
  try {
    const { data } = await uploadWorkOrderAttachment(wo.value.id, opt.file as File)
    wo.value.attachments = [...(wo.value.attachments || []), data]
    ElMessage.success(`已上传 ${data.fileName}`)
    opt.onSuccess?.(data as never)
    await load()
  } catch (e) {
    const err = e as Error
    opt.onError?.(err as unknown as Parameters<UploadRequestOptions['onError']>[0])
    ElMessage.error(err.message || '上传失败')
  } finally {
    attaching.value = false
  }
}

async function onDownloadAttach(a: WorkOrderAttachment) {
  if (!wo.value) return
  try {
    await downloadWorkOrderAttachment(wo.value.id, a.id, a.fileName)
  } catch (e) {
    ElMessage.error((e as Error).message || '下载失败')
  }
}

async function onDeleteAttach(a: WorkOrderAttachment) {
  if (!wo.value) return
  try {
    await ElMessageBox.confirm(`删除附件「${a.fileName}」？`, '删除附件', { type: 'warning' })
  } catch {
    return
  }
  try {
    await deleteWorkOrderAttachment(wo.value.id, a.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function downloadReport() {
  if (!wo.value) return
  reportDownloading.value = true
  try {
    await downloadWorkOrderVulnReport(wo.value.id, wo.value.ticketNo)
    ElMessage.success('已开始下载')
  } catch (e) {
    ElMessage.error((e as Error).message || '下载失败')
  } finally {
    reportDownloading.value = false
  }
}

async function doApplyOutcomes() {
  const { total, follow, defer, closeNow, fp } = outcomeCounts()
  if (!total) {
    ElMessage.warning('没有可编辑的子项')
    return
  }
  if (fp && !remark.value.trim()) {
    ElMessage.warning('误报须填写备注')
    return
  }
  const parts = [countsConfirmText(false)]
  if (fp) {
    parts.push('误报将提交审批，审批通过后关闭对应漏洞。')
  }
  if (closeNow - fp > 0) {
    parts.push('本单关闭将立即结束对应漏洞；若无剩余子项，本工单同时结束。')
  }
  if (defer) {
    parts.push('「未完成」仅保存结论，向前推进时拆出新工单。')
  }
  if (!closeNow && follow === total) {
    parts.push('当前均为随工单推进，不关闭、不拆单。')
  }
  try {
    await ElMessageBox.confirm(parts.filter(Boolean).join(''), '应用子项结论', { type: 'warning' })
  } catch {
    return
  }
  acting.value = true
  try {
    const { data } = await applyWorkOrderItemOutcomes(id.value, {
      items: collectItemOutcomes(),
      remark: remark.value || undefined,
    })
    wo.value = data
    ElMessage.success(data.message || '已应用子项结论')
    await maybeOpenSplit(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function doTransition(t: WorkOrderTransition) {
  if ((t.remarkRequired === 'REQUIRED' || outcomeCounts().fp) && !remark.value.trim()) {
    ElMessage.warning(outcomeCounts().fp ? '误报须填写备注' : '请填写备注')
    return
  }
  if (t.attachmentRequired === 'REQUIRED') {
    const n = (wo.value?.attachments || []).filter((a) => a.stageCode === wo.value?.currentStageCode).length
    if (!n) {
      ElMessage.warning('该流转须上传附件')
      return
    }
  }
  const forward = t.type !== 'BACKWARD'
  const { follow, defer } = outcomeCounts()
  if (forward && defer && follow === 0) {
    ElMessage.warning('没有可随工单推进的漏洞。请至少将一条设为「随工单推进」，或先点「应用子项结论」关闭已完成项。')
    return
  }
  const extra = countsConfirmText(forward)
  try {
    await ElMessageBox.confirm(`${extra}确认${transitionLabel(t)}？`, '确认流转', { type: 'warning' })
  } catch {
    return
  }
  acting.value = true
  try {
    const { data } = await transitionWorkOrder(id.value, {
      toStage: t.to,
      remark: remark.value || undefined,
      itemOutcomes: collectItemOutcomes(),
    })
    wo.value = data
    remark.value = ''
    ElMessage.success(data.message || '已提交')
    await maybeOpenSplit(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function doApprove() {
  acting.value = true
  try {
    const { data } = await approveWorkOrder(id.value, { remark: decisionRemark.value || undefined })
    wo.value = data
    decisionRemark.value = ''
    ElMessage.success(data.message || '已通过')
    await maybeOpenSplit(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function doReject() {
  acting.value = true
  try {
    const { data } = await rejectWorkOrder(id.value, { remark: decisionRemark.value || undefined })
    wo.value = data
    decisionRemark.value = ''
    ElMessage.success('已驳回')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function doReassign() {
  if (!reassignUserId.value) {
    ElMessage.warning('请选择新负责人')
    return
  }
  acting.value = true
  try {
    const { data } = await reassignWorkOrder(id.value, {
      assigneeId: reassignUserId.value,
      remark: reassignRemark.value || undefined,
    })
    wo.value = data
    reassignOpen.value = false
    ElMessage.success('已转派')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

function openSuspend() {
  suspendRemark.value = ''
  resumePlan.value = 'DATE'
  resumeDueOn.value = ''
  suspendOpen.value = true
}

async function doSuspend() {
  if (!suspendRemark.value.trim()) {
    ElMessage.warning('请填写挂起备注')
    return
  }
  if (resumePlan.value === 'DATE' && !resumeDueOn.value) {
    ElMessage.warning('请选择预计恢复日，或改为待定')
    return
  }
  acting.value = true
  try {
    const { data } = await suspendWorkOrder(id.value, {
      remark: suspendRemark.value.trim(),
      resumePlan: resumePlan.value,
      resumeDueOn: resumePlan.value === 'DATE' ? resumeDueOn.value : undefined,
    })
    wo.value = data
    suspendOpen.value = false
    ElMessage.success('已挂起')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function doResume() {
  acting.value = true
  try {
    const { data } = await resumeWorkOrder(id.value)
    wo.value = data
    ElMessage.success('已恢复，处置时限已按挂起天数顺延')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

function openCountersign() {
  countersignRemark.value = ''
  countersignTo.value = countersignTransitions.value[0]?.to || ''
  countersignUserIds.value = []
  countersignOpen.value = true
}

async function doCountersign() {
  if (!countersignRemark.value.trim()) {
    ElMessage.warning('请填写加签备注')
    return
  }
  if (!countersignUserIds.value.length) {
    ElMessage.warning('请选择加签人')
    return
  }
  if (!pendingAppr.value && !countersignTo.value) {
    ElMessage.warning('请选择加签通过后要进入的阶段')
    return
  }
  acting.value = true
  try {
    const { data } = await countersignWorkOrder(id.value, {
      remark: countersignRemark.value.trim(),
      userIds: countersignUserIds.value,
      toStage: pendingAppr.value ? undefined : countersignTo.value,
    })
    wo.value = data
    countersignOpen.value = false
    ElMessage.success(typeof data.message === 'string' ? data.message : '已加签')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function loadUsers() {
  try {
    const { data } = await listUsers()
    users.value = data || []
  } catch {
    /* ignore */
  }
}

onMounted(() => {
  load()
  loadUsers()
})
watch(id, () => {
  activeTab.value = 'handle'
  load()
})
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
.detail-card {
  margin-bottom: 12px;
}
.detail-tabs :deep(.el-tabs__header) {
  margin-bottom: 16px;
}
.inner-card {
  border: none;
  box-shadow: none;
}
.action-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.split-preview {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  margin: 0 0 12px;
  padding: 8px 12px;
  border-radius: 6px;
  background: var(--el-color-warning-light-9);
  font-size: 13px;
}
.attach-hint,
.item-hint {
  margin: 0 0 10px;
  font-size: 13px;
  color: var(--muted);
}
.attach-list {
  margin: 10px 0 0;
  padding: 0;
  list-style: none;
}
.attach-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 6px 0;
  border-top: 1px dashed var(--el-border-color-lighter);
  font-size: 13px;
}
.attach-name {
  background: none;
  border: none;
  padding: 0;
  color: var(--el-color-primary);
  cursor: pointer;
}
.muted {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
</style>
