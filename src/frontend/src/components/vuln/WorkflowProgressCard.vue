<script setup lang="ts">
import { computed } from 'vue'
import { formatDateTime } from '@/utils/datetime'
import type { WorkOrderFlowStage, WorkOrderHandlerLog, WorkOrderNextAction } from '@/api/workOrder'

const props = defineProps<{
  workflowName?: string | null
  versionNo?: number | null
  currentStageName?: string | null
  currentHandlerName?: string | null
  pending?: boolean
  ended?: boolean
  stages?: WorkOrderFlowStage[] | null
  nextActions?: WorkOrderNextAction[] | null
  logs?: WorkOrderHandlerLog[] | null
}>()

const mainStages = computed(() => (props.stages || []).filter((s) => s.type !== 'MARK'))

const activeStep = computed(() => {
  const idx = mainStages.value.findIndex((s) => s.current)
  if (idx >= 0) return idx
  const reached = mainStages.value.filter((s) => s.reached).length
  return Math.max(reached - 1, 0)
})

const progressLogs = computed(() => [...(props.logs || [])])

function stepDescription(s: WorkOrderFlowStage) {
  if (s.current) {
    if (props.ended) return '已结束'
    const who = props.currentHandlerName ? ` · ${props.currentHandlerName}` : ''
    return (props.pending ? '待审批' : '当前') + who
  }
  if (s.reached) return '已完成'
  return '未到达'
}

function stageName(code?: string | null) {
  if (!code) return '-'
  const hit = (props.stages || []).find((s) => s.code === code)
  return hit?.name || code
}
</script>

<template>
  <div class="flow-panel">
    <div class="flow-meta">
      <span>流程：{{ workflowName || '未配置' }}</span>
      <span v-if="versionNo != null">版本 v{{ versionNo }}</span>
      <span>当前阶段：{{ currentStageName || '-' }}</span>
    </div>

    <div class="handler-banner">
      <div>
        <span class="muted">{{ ended ? '最后处理人' : '当前处理人' }}</span>
        <strong>{{ currentHandlerName || '未指定' }}</strong>
        <el-tag v-if="pending" size="small" type="warning" effect="plain">待审批</el-tag>
      </div>
    </div>

    <el-steps
      v-if="mainStages.length"
      :active="activeStep"
      finish-status="success"
      align-center
      class="flow-steps"
    >
      <el-step
        v-for="s in mainStages"
        :key="s.code"
        :title="s.name"
        :description="stepDescription(s)"
      />
    </el-steps>
    <el-empty v-else description="当前工单未绑定流程阶段" :image-size="56" />

    <div v-if="nextActions?.length" class="next-box">
      <div class="next-title">下一步</div>
      <div v-for="(a, idx) in nextActions" :key="`${a.to}-${idx}`" class="next-row">
        <el-tag
          size="small"
          :type="a.pending ? 'warning' : a.type === 'BACKWARD' || a.type === 'ABNORMAL' ? 'warning' : 'primary'"
          effect="plain"
        >
          {{ a.type === 'BACKWARD' ? '回退' : a.type === 'ABNORMAL' ? '异常结束' : '推进' }}
        </el-tag>
        <span>至「{{ a.toName || a.to }}」</span>
        <span v-if="a.triggerLabel && a.triggerLabel !== '手动'" class="muted">· 触发：{{ a.triggerLabel }}</span>
        <span class="next-who">{{ a.handlerText }}</span>
      </div>
    </div>
    <div v-else-if="!pending" class="next-box muted">{{ ended ? '工单已结束' : '当前阶段未配置后续流转' }}</div>

    <h4 class="sub-title">处理进度</h4>
    <el-empty v-if="!progressLogs.length" description="暂无处理记录" :image-size="56" />
    <el-timeline v-else class="progress-timeline">
      <el-timeline-item
        v-for="h in progressLogs"
        :key="h.id"
        :timestamp="formatDateTime(h.createdAt)"
        placement="top"
        :type="h.eventType === 'APPROVAL_REJECT' ? 'warning' : h.eventType === 'TRANSITION' ? 'primary' : 'success'"
      >
        <div class="log-main">
          <strong>{{ h.eventTypeLabel || h.eventType }}</strong>
          <span v-if="h.actorName" class="muted"> · 操作人 {{ h.actorName }}</span>
        </div>
        <div v-if="h.toAssigneeName || h.fromAssigneeName" class="muted">
          <template v-if="h.eventType === 'REASSIGN'">
            {{ h.fromAssigneeName || '-' }} → {{ h.toAssigneeName || '-' }}
          </template>
          <template v-else-if="h.toAssigneeName">处理人：{{ h.toAssigneeName }}</template>
        </div>
        <div v-if="h.fromStage || h.toStage" class="muted">
          阶段：{{ stageName(h.fromStage) }} → {{ stageName(h.toStage) }}
        </div>
        <div v-if="h.remark">{{ h.remark }}</div>
      </el-timeline-item>
    </el-timeline>
  </div>
</template>

<style scoped>
.flow-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  margin-bottom: 12px;
  font-size: 13px;
  color: var(--muted);
}
.handler-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
  padding: 12px 14px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 6px;
  background: var(--el-fill-color-blank);
}
.handler-banner .muted {
  margin-right: 8px;
  font-size: 13px;
}
.handler-banner strong {
  margin-right: 8px;
  font-size: 15px;
}
.flow-steps {
  margin: 8px 0 16px;
}
.next-box {
  margin: 0 0 16px;
  padding: 10px 12px;
  border: 1px dashed var(--el-border-color);
  border-radius: 6px;
}
.next-title {
  font-weight: 600;
  margin-bottom: 8px;
}
.next-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
  font-size: 13px;
}
.next-row:last-child {
  margin-bottom: 0;
}
.next-who {
  color: var(--el-color-primary);
}
.sub-title {
  margin: 8px 0 12px;
  font-size: 14px;
}
.progress-timeline {
  padding-left: 4px;
}
.log-main {
  margin-bottom: 2px;
}
.muted {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
</style>
