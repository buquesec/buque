<template>
  <el-popover
    placement="bottom-end"
    :width="380"
    trigger="click"
    @show="onShow"
  >
    <template #reference>
      <button type="button" class="bell-btn" aria-label="消息">
        <el-badge :value="unread" :hidden="unread < 1" :max="99">
          <el-icon :size="18"><Bell /></el-icon>
        </el-badge>
      </button>
    </template>
    <div class="bell-panel">
      <div class="bell-head">
        <span>消息</span>
        <el-button link type="primary" @click="goInbox">全部</el-button>
      </div>
      <div v-if="loading" class="bell-empty">加载中…</div>
      <div v-else-if="!items.length" class="bell-empty">暂无消息</div>
      <button
        v-for="item in items"
        :key="item.id"
        type="button"
        class="bell-item"
        :class="{ unread: !item.read }"
        @click="openItem(item)"
      >
        <div class="bell-title">{{ item.title }}</div>
        <div class="bell-body">{{ item.body }}</div>
        <div class="bell-time">{{ formatDateTime(item.createdAt) }}</div>
      </button>
    </div>
  </el-popover>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Bell } from '@element-plus/icons-vue'
import {
  markNotificationRead,
  previewNotifications,
  unreadNotificationCount,
  type InAppMessage,
} from '@/api/notify'
import { formatDateTime } from '@/utils/datetime'

const router = useRouter()
const unread = ref(0)
const items = ref<InAppMessage[]>([])
const loading = ref(false)
let timer: ReturnType<typeof setInterval> | null = null

async function refreshCount() {
  try {
    const { data } = await unreadNotificationCount()
    unread.value = data.count || 0
  } catch {
    /* ignore poll errors */
  }
}

async function onShow() {
  loading.value = true
  try {
    const { data } = await previewNotifications()
    items.value = data || []
    await refreshCount()
  } catch {
    items.value = []
  } finally {
    loading.value = false
  }
}

async function openItem(item: InAppMessage) {
  try {
    if (!item.read) await markNotificationRead(item.id)
  } catch {
    /* still navigate */
  }
  unread.value = Math.max(0, unread.value - (item.read ? 0 : 1))
  item.read = true
  window.dispatchEvent(new Event('notify-refresh'))
  if (item.linkPath) {
    router.push(item.linkPath)
  } else {
    router.push('/notifications')
  }
}

function goInbox() {
  router.push('/notifications')
}

onMounted(() => {
  refreshCount()
  timer = setInterval(refreshCount, 60_000)
  window.addEventListener('notify-refresh', refreshCount)
})

onUnmounted(() => {
  if (timer) clearInterval(timer)
  window.removeEventListener('notify-refresh', refreshCount)
})
</script>

<style scoped>
.bell-btn {
  border: none;
  background: transparent;
  color: var(--text-regular);
  cursor: pointer;
  padding: 6px 8px;
  display: inline-flex;
  align-items: center;
  border-radius: 6px;
}
.bell-btn:hover {
  background: var(--nav-hover-bg);
  color: var(--nav-strong);
}
.bell-panel {
  max-height: 420px;
  overflow: auto;
}
.bell-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  font-weight: 600;
}
.bell-empty {
  padding: 16px 0;
  text-align: center;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.bell-item {
  display: block;
  width: 100%;
  text-align: left;
  border: none;
  background: transparent;
  padding: 8px 4px;
  border-radius: 6px;
  cursor: pointer;
}
.bell-item:hover {
  background: var(--el-fill-color-light);
}
.bell-item.unread .bell-title {
  font-weight: 650;
}
.bell-title {
  font-size: 13px;
  color: var(--el-text-color-primary);
}
.bell-body {
  margin-top: 2px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.45;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.bell-time {
  margin-top: 4px;
  font-size: 11px;
  color: var(--el-text-color-placeholder);
}
</style>
