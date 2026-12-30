<template>
  <div class="page">
    <div class="page-topbar">
      <h1>我的待办</h1>
      <div class="toolbar-actions">
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card">
        <el-tabs v-model="view" @tab-change="onTab">
          <el-tab-pane label="我的待办" name="TODO" />
          <el-tab-pane label="我参与的" name="PARTICIPATED" />
          <el-tab-pane label="我创建的" name="CREATED" />
          <el-tab-pane label="超期" name="OVERDUE" />
          <el-tab-pane label="挂起" name="SUSPENDED" />
          <el-tab-pane v-if="canAll" label="进行中" name="ALL" />
        </el-tabs>
        <el-table :data="rows" v-loading="loading" stripe>
          <el-table-column prop="ticketNo" label="工单号" min-width="150" show-overflow-tooltip />
          <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
          <el-table-column label="漏洞数" width="120" align="center">
            <template #default="{ row }">
              <span v-if="row.itemChangePreview?.countChanged">
                {{ row.itemChangePreview.currentCount }} → {{ row.itemChangePreview.afterCount }}
              </span>
              <span v-else>{{ row.itemCount ?? 1 }}</span>
              <el-tag
                v-if="row.itemChangePreview?.willSplit"
                size="small"
                type="warning"
                effect="plain"
                style="margin-left: 4px"
              >拆单</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="类型" width="100">
            <template #default="{ row }">{{ todoTypeLabel(row.todoType) }}</template>
          </el-table-column>
          <el-table-column label="状态" width="120">
            <template #default="{ row }">
              {{ statusLabel(row.status) }}
              <el-tag v-if="row.suspended" size="small" type="warning" effect="plain" style="margin-left: 4px">挂起</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="currentStageName" label="当前阶段" width="110" />
          <el-table-column prop="assigneeName" label="负责人" width="110" show-overflow-tooltip />
          <el-table-column label="更新时间" width="170">
            <template #default="{ row }">{{ formatDateTime(row.updatedAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="64" fixed="right">
            <template #default="{ row }">
              <RowOp
                :tip="row.status === 'ACTIVE' ? '办理' : '查看'"
                :icon="row.status === 'ACTIVE' ? Finished : View"
                @click="$router.push(`/work-orders/${row.id}`)"
              />
            </template>
          </el-table-column>
        </el-table>
        <div class="pager" v-if="total > size">
          <el-pagination
            background
            layout="total, prev, pager, next"
            :total="total"
            :page-size="size"
            :current-page="page + 1"
            @current-change="(p: number) => { page = p - 1; load() }"
          />
        </div>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Finished, View } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import { listWorkOrderTodos, type WorkOrderSummary } from '@/api/workOrder'
import { formatDateTime } from '@/utils/datetime'
import { useUserStore } from '@/stores/user'

const user = useUserStore()
const route = useRoute()
const canAll = (user.me?.roles || []).includes('PLATFORM_ADMIN')

const view = ref(typeof route.query.view === 'string' && route.query.view ? route.query.view : 'TODO')
const rows = ref<WorkOrderSummary[]>([])
const loading = ref(false)
const page = ref(0)
const size = 20
const total = ref(0)

function todoTypeLabel(t?: string) {
  if (t === 'APPROVAL') return '待审批'
  if (t === 'ASSIGNEE') return '待办理'
  if (t === 'APPROVED') return '曾审批'
  if (t === 'CREATED') return '我创建'
  return '-'
}

function statusLabel(s?: string) {
  if (s === 'ACTIVE') return '进行中'
  if (s === 'CLOSED') return '已结束'
  if (s === 'CANCELLED') return '已取消'
  return s || '-'
}

function onTab() {
  page.value = 0
  load()
}

async function load() {
  loading.value = true
  try {
    const { data } = await listWorkOrderTodos({ view: view.value, page: page.value, size })
    rows.value = data.content || []
    total.value = data.totalElements || 0
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

onMounted(load)
watch(
  () => route.query.view,
  (next) => {
    view.value = typeof next === 'string' && next ? next : 'TODO'
    page.value = 0
    load()
  },
)
</script>

<style scoped>
.pager {
  margin-top: 12px;
  display: flex;
  justify-content: flex-end;
}
</style>
