<template>
  <div class="page">
    <div class="page-topbar">
      <h1>日志管理</h1>
    </div>
    <div class="page-body">
      <el-card shadow="never" class="proto-card query-card" style="margin-bottom: 12px">
        <el-form class="query-form" @submit.prevent>
          <el-form-item label="分类">
            <el-select v-model="query.category" clearable placeholder="全部" style="width: 140px">
              <el-option v-for="c in categories" :key="c.value" :label="c.label" :value="c.value" />
            </el-select>
          </el-form-item>
          <el-form-item label="等级">
            <el-select v-model="query.level" clearable placeholder="全部" style="width: 120px">
              <el-option v-for="l in levels" :key="l.value" :label="l.label" :value="l.value" />
            </el-select>
          </el-form-item>
          <el-form-item label="关键词">
            <el-input v-model="query.keyword" clearable placeholder="标题/详情/操作人" style="width: 200px" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :disabled="!can('system.logs.query')" @click="search">查询</el-button>
            <el-button @click="reset">重置</el-button>
          </el-form-item>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card table-card">
        <div class="table-wrap">
          <el-table :data="rows" v-loading="loading" stripe style="width: 100%">
            <el-table-column label="时间" width="170">
              <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
            </el-table-column>
            <el-table-column label="分类" width="110">
              <template #default="{ row }">{{ categoryLabel(row.category) }}</template>
            </el-table-column>
            <el-table-column label="等级" width="100">
              <template #default="{ row }">
                <el-tag :type="levelTag(row.level)" size="small">{{ levelLabel(row.level) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="action" label="动作" width="150" show-overflow-tooltip />
            <el-table-column prop="title" label="摘要" min-width="160" show-overflow-tooltip />
            <el-table-column prop="operatorUsername" label="操作人" width="120" />
            <el-table-column prop="clientIp" label="IP" width="130" />
            <el-table-column label="结果" width="80">
              <template #default="{ row }">
                <el-tag :type="row.success ? 'success' : 'danger'" size="small" effect="plain">
                  {{ row.success ? '成功' : '失败' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="详情" min-width="200" show-overflow-tooltip>
              <template #default="{ row }">{{ row.detail || '—' }}</template>
            </el-table-column>
          </el-table>
        </div>
        <div class="pager-bar">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next, jumper"
            :total="total"
            v-model:page-size="size"
            :current-page="page + 1"
            :page-sizes="[10, 20, 50]"
            @current-change="(p: number) => { page = p - 1; load() }"
            @size-change="() => { page = 0; load() }"
          />
        </div>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { listOpLogMeta, listOpLogs, type OpLog, type OpLogMetaItem } from '@/api/system'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'

const { can } = usePermission()

const loading = ref(false)
const rows = ref<OpLog[]>([])
const total = ref(0)
const page = ref(0)
const size = ref(20)
const categories = ref<OpLogMetaItem[]>([])
const levels = ref<OpLogMetaItem[]>([])

const query = reactive({
  category: '',
  level: '',
  keyword: '',
})

function categoryLabel(code: string) {
  return categories.value.find((c) => c.value === code)?.label || code
}

function levelLabel(code: string) {
  return levels.value.find((l) => l.value === code)?.label || code
}

function levelTag(level: string) {
  if (level === 'ERROR' || level === 'CRITICAL') return 'danger'
  if (level === 'WARN') return 'warning'
  return 'info'
}

async function loadMeta() {
  const { data } = await listOpLogMeta()
  categories.value = data.categories
  levels.value = data.levels
}

async function load() {
  if (!can('system.logs.query') && !can('system.logs')) {
    ElMessage.warning('无日志查询权限')
    return
  }
  loading.value = true
  try {
    const { data } = await listOpLogs({
      page: page.value,
      size: size.value,
      category: query.category || undefined,
      level: query.level || undefined,
      keyword: query.keyword || undefined,
    })
    rows.value = data.content
    total.value = data.totalElements
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function search() {
  page.value = 0
  load()
}

function reset() {
  query.category = ''
  query.level = ''
  query.keyword = ''
  page.value = 0
  load()
}

onMounted(async () => {
  try {
    await loadMeta()
  } catch {
    // ignore
  }
  load()
})
</script>

<style scoped>
.page {
  min-width: 0;
  overflow-x: hidden;
}
.query-form {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: flex-end;
}
.query-form :deep(.el-form-item) {
  margin-bottom: 8px;
  margin-right: 0;
}
.table-card {
  min-width: 0;
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
}
.pager-bar {
  margin-top: 14px;
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
}
</style>
