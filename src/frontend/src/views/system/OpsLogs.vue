<template>
  <div class="page">
    <div class="page-topbar">
      <h1>运维日志</h1>
      <div>
        <el-button @click="load">刷新</el-button>
        <el-button type="primary" :disabled="!rows.length" @click="packAll">打包下载全部</el-button>
      </div>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card">
        <p class="hint">按服务类别分文件。每次关键操作成功后追加一条，内容包含请求参数和响应。工具报文来自对接时的原始请求和回应。</p>
        <el-table :data="rows" v-loading="loading" stripe>
          <el-table-column prop="label" label="类别" width="140" />
          <el-table-column prop="name" label="日期" width="140" />
          <el-table-column label="大小" width="120">
            <template #default="{ row }">{{ formatSize(row.size) }}</template>
          </el-table-column>
          <el-table-column label="更新时间" min-width="180">
            <template #default="{ row }">{{ formatDateTime(row.updatedAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="92">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="下载" :icon="Download" @click="downloadOne(row)" />
                <RowOp tip="打包该类别" :icon="Box" @click="packCategory(row)" />
              </div>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { Box, Download } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  downloadOpsLogFile,
  downloadOpsLogPack,
  listOpsLogFiles,
  type OpsLogFile,
} from '@/api/system'
import { formatDateTime } from '@/utils/datetime'

const loading = ref(false)
const rows = ref<OpsLogFile[]>([])

function formatSize(size: number) {
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  return `${(size / 1024 / 1024).toFixed(1)} MB`
}

async function load() {
  loading.value = true
  try {
    const { data } = await listOpsLogFiles()
    rows.value = data
  } catch (err) {
    ElMessage.error(err instanceof Error ? err.message : '加载日志文件失败')
  } finally {
    loading.value = false
  }
}

async function downloadOne(row: OpsLogFile) {
  try {
    await downloadOpsLogFile(row)
  } catch (err) {
    ElMessage.error(err instanceof Error ? err.message : '下载失败')
  }
}

async function packCategory(row: OpsLogFile) {
  try {
    await downloadOpsLogPack(row.category, `${row.label}-日志.zip`)
  } catch (err) {
    ElMessage.error(err instanceof Error ? err.message : '打包失败')
  }
}

async function packAll() {
  try {
    await downloadOpsLogPack()
  } catch (err) {
    ElMessage.error(err instanceof Error ? err.message : '打包失败')
  }
}

onMounted(load)
</script>

<style scoped>
.hint {
  margin: 0 0 12px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.page-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
</style>
