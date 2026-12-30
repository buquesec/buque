<script setup lang="ts">
import { computed } from 'vue'
import { formatDateTime } from '@/utils/datetime'

export interface HandlerLogRow {
  id: number
  eventType: string
  eventTypeLabel?: string
  actorName?: string
  fromAssigneeName?: string
  toAssigneeName?: string
  fromStage?: string
  toStage?: string
  remark?: string
  createdAt?: string
}

const props = defineProps<{
  logs?: HandlerLogRow[] | null
  currentHandlerName?: string | null
  processHandlers?: Array<{ userId: number; displayName?: string }> | null
}>()

const ordered = computed(() => [...(props.logs || [])].reverse())
const hasLogs = computed(() => (props.logs?.length || 0) > 0)
</script>

<template>
  <el-popover
    placement="top"
    :width="380"
    trigger="hover"
    :disabled="!hasLogs"
    popper-class="handler-process-popper"
  >
    <template #reference>
      <span class="handler-pop-trigger" :class="{ 'is-hoverable': hasLogs }">
        <slot />
      </span>
    </template>
    <div class="handler-pop">
      <div class="handler-pop-head">处理人与过程</div>
      <div v-if="currentHandlerName" class="handler-pop-current">
        当前处理人：<strong>{{ currentHandlerName }}</strong>
      </div>
      <div v-if="processHandlers?.length" class="handler-pop-people">
        <el-tag
          v-for="h in processHandlers"
          :key="h.userId"
          size="small"
          effect="plain"
          style="margin: 0 4px 4px 0"
        >{{ h.displayName }}</el-tag>
      </div>
      <el-timeline class="handler-pop-timeline">
        <el-timeline-item
          v-for="h in ordered"
          :key="h.id"
          :timestamp="formatDateTime(h.createdAt)"
          placement="top"
        >
          <div>
            <strong>{{ h.eventTypeLabel || h.eventType }}</strong>
            <span v-if="h.actorName"> · 操作人 {{ h.actorName }}</span>
          </div>
          <div v-if="h.toAssigneeName || h.fromAssigneeName" class="muted">
            <template v-if="h.eventType === 'REASSIGN'">
              {{ h.fromAssigneeName || '-' }} → {{ h.toAssigneeName || '-' }}
            </template>
            <template v-else-if="h.toAssigneeName">处理人：{{ h.toAssigneeName }}</template>
          </div>
          <div v-if="h.fromStage || h.toStage" class="muted">
            阶段：{{ h.fromStage || '-' }} → {{ h.toStage || '-' }}
          </div>
          <div v-if="h.remark">{{ h.remark }}</div>
        </el-timeline-item>
      </el-timeline>
    </div>
  </el-popover>
</template>

<style scoped>
.handler-pop-trigger.is-hoverable {
  cursor: help;
  border-bottom: 1px dashed var(--el-color-primary);
}
.handler-pop-head {
  font-weight: 600;
  margin-bottom: 8px;
}
.handler-pop-current {
  font-size: 13px;
  margin-bottom: 6px;
}
.handler-pop-people {
  margin-bottom: 10px;
}
.handler-pop-timeline {
  max-height: 320px;
  overflow: auto;
  padding-left: 2px;
}
.muted {
  color: var(--el-text-color-secondary);
  margin-top: 2px;
  font-size: 12px;
}
</style>
