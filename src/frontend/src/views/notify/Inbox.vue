<template>
  <div class="page">
    <div class="page-topbar">
      <h1>消息</h1>
      <div class="toolbar-actions">
        <el-checkbox v-model="unreadOnly" @change="onFilter">仅未读</el-checkbox>
        <el-button :disabled="!unread" @click="readAll">全部已读</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card">
        <el-table :data="rows" v-loading="loading" stripe @row-click="openRow">
          <el-table-column label="" width="44">
            <template #default="{ row }">
              <span class="dot" :class="{ unread: !row.read }" />
            </template>
          </el-table-column>
          <el-table-column prop="title" label="标题" min-width="160" show-overflow-tooltip />
          <el-table-column prop="body" label="内容" min-width="320" show-overflow-tooltip />
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
        </el-table>
        <p v-if="!loading && !rows.length" class="hint">暂无消息</p>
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
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  listNotifications,
  markAllNotificationsRead,
  markNotificationRead,
  unreadNotificationCount,
  type InAppMessage,
} from '@/api/notify'
import { formatDateTime } from '@/utils/datetime'

const router = useRouter()
const loading = ref(false)
const unreadOnly = ref(false)
const rows = ref<InAppMessage[]>([])
const total = ref(0)
const page = ref(0)
const size = 20
const unread = ref(0)

async function load() {
  loading.value = true
  try {
    const { data } = await listNotifications({
      unreadOnly: unreadOnly.value,
      page: page.value,
      size,
    })
    rows.value = data.content || []
    total.value = data.totalElements || 0
    const c = await unreadNotificationCount()
    unread.value = c.data.count || 0
    window.dispatchEvent(new Event('notify-refresh'))
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function onFilter() {
  page.value = 0
  load()
}

async function readAll() {
  try {
    await markAllNotificationsRead()
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openRow(row: InAppMessage) {
  try {
    if (!row.read) await markNotificationRead(row.id)
    window.dispatchEvent(new Event('notify-refresh'))
  } catch {
    /* still navigate */
  }
  if (row.linkPath) {
    router.push(row.linkPath)
  }
}

onMounted(load)
</script>

<style scoped>
.toolbar-actions {
  display: flex;
  align-items: center;
  gap: 12px;
}
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: transparent;
}
.dot.unread {
  background: var(--el-color-primary);
}
.hint {
  margin: 16px 0 0;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.pager {
  margin-top: 12px;
  display: flex;
  justify-content: flex-end;
}
:deep(.el-table__row) {
  cursor: pointer;
}
</style>
