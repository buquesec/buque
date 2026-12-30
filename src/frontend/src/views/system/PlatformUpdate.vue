<template>
  <div class="page">
    <div class="page-topbar">
      <h1>平台更新</h1>
      <el-upload
        v-if="canUpload"
        :show-file-list="false"
        :auto-upload="false"
        accept=".zip"
        :disabled="uploading"
        :on-change="onPicked"
      >
        <el-button type="primary" :loading="uploading">上传 APP 更新包</el-button>
      </el-upload>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="当前版本">{{ overview?.productVersion || '-' }}</el-descriptions-item>
          <el-descriptions-item label="验签密钥">
            <el-tag :type="overview?.hmacConfigured ? 'success' : 'danger'" size="small" effect="plain">
              {{ overview?.hmacConfigured ? '已配置' : '未配置' }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="安装目录">{{ overview?.installRoot || '-' }}</el-descriptions-item>
          <el-descriptions-item label="换包脚本">
            <el-tag :type="overview?.applyScriptPresent ? 'success' : 'warning'" size="small" effect="plain">
              {{ overview?.applyScriptPresent ? '已找到' : '未找到' }}
            </el-tag>
            <span class="mono">{{ overview?.applyScript || 'scripts/deploy/apply-update.ps1' }}</span>
          </el-descriptions-item>
        </el-descriptions>
      </el-card>

      <el-card shadow="never" class="proto-card" style="margin-top: 12px">
        <el-table :data="overview?.packs || []" stripe>
          <el-table-column prop="toVersion" label="目标版本" width="120" />
          <el-table-column label="状态" width="110">
            <template #default="{ row }">
              <el-tag :type="statusType(row.status)" size="small" effect="plain">{{ statusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="originalFilename" label="文件" min-width="180" show-overflow-tooltip />
          <el-table-column label="内容" width="120">
            <template #default="{ row }">
              {{ row.hasJar ? 'jar' : '' }}{{ row.hasJar && row.hasFrontend ? ' + ' : '' }}{{ row.hasFrontend ? '前端' : '' }}
            </template>
          </el-table-column>
          <el-table-column label="校验说明" min-width="220" show-overflow-tooltip>
            <template #default="{ row }">{{ row.errorMessage || row.verifyMessage || '—' }}</template>
          </el-table-column>
          <el-table-column v-if="canApply" label="操作" width="64" fixed="right">
            <template #default="{ row }">
              <RowOp
                :tip="row.status === 'VERIFIED' || row.status === 'FAILED' ? '应用更新' : '当前状态不能应用'"
                :icon="Upload"
                :disabled="row.status !== 'VERIFIED' && row.status !== 'FAILED'"
                :loading="applyingId === row.id"
                @click="apply(row)"
              />
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox, type UploadFile } from 'element-plus'
import { Upload } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  applyPlatformUpdate,
  getPlatformUpdates,
  uploadPlatformUpdate,
  type PlatformUpdateOverview,
  type PlatformUpdatePack,
} from '@/api/system'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()
const canUpload = computed(() => can('system.update.upload'))
const canApply = computed(() => can('system.update.apply'))
const loading = ref(false)
const uploading = ref(false)
const applyingId = ref<number | null>(null)
const overview = ref<PlatformUpdateOverview | null>(null)
let pollTimer: ReturnType<typeof setInterval> | null = null

function statusLabel(s: string) {
  return (
    {
      UPLOADING: '上传中',
      VERIFIED: '已校验',
      APPLYING: '应用中',
      APPLIED: '已应用',
      FAILED: '失败',
    } as Record<string, string>
  )[s] || s
}

function statusType(s: string) {
  return (
    {
      VERIFIED: 'success',
      APPLYING: 'warning',
      APPLIED: 'success',
      FAILED: 'danger',
    } as Record<string, 'success' | 'warning' | 'danger' | 'info'>
  )[s] || 'info'
}

async function load() {
  loading.value = true
  try {
    const { data } = await getPlatformUpdates()
    overview.value = data
    const applying = data.packs?.some((p) => p.status === 'APPLYING')
    if (applying) startPoll()
    else stopPoll()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function startPoll() {
  if (pollTimer) return
  pollTimer = setInterval(() => {
    getPlatformUpdates()
      .then(({ data }) => {
        overview.value = data
        if (!data.packs?.some((p) => p.status === 'APPLYING')) {
          stopPoll()
        }
      })
      .catch(() => {
        /* 重启期间接口会短暂不可用 */
      })
  }, 4000)
}

function stopPoll() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

async function onPicked(file: UploadFile) {
  const raw = file.raw
  if (!raw) return
  uploading.value = true
  try {
    const { data } = await uploadPlatformUpdate(raw)
    ElMessage.success(data.verifyMessage || '验签通过')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    uploading.value = false
  }
}

async function apply(row: PlatformUpdatePack) {
  try {
    await ElMessageBox.confirm(
      `将把平台升级到 ${row.toVersion}。服务会短暂中断；健康检查失败则回滚。确认应用？`,
      '应用更新',
      { type: 'warning' },
    )
  } catch {
    return
  }
  applyingId.value = row.id
  try {
    const { data } = await applyPlatformUpdate(row.id)
    if (data.launched === false && data.applyCommand) {
      ElMessage.warning('未能自动拉起脚本，请在服务器执行：' + data.applyCommand)
    } else {
      ElMessage.success('已开始换包')
    }
    startPoll()
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    applyingId.value = null
  }
}

onMounted(load)
onBeforeUnmount(stopPoll)
</script>

<style scoped>
.mono {
  margin-left: 8px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  word-break: break-all;
}
</style>
