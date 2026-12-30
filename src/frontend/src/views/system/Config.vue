<template>
  <div class="page">
    <div class="page-topbar">
      <h1>系统信息配置</h1>
    </div>
    <div class="page-body config-grid" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head">
            <span>产品信息</span>
            <el-button
              v-if="can('system.config.editProduct')"
              type="primary"
              size="small"
              :loading="savingProduct"
              @click="saveProduct"
            >保存</el-button>
          </div>
        </template>
        <el-form label-width="96px" class="product-form">
          <el-form-item label="产品名称" required>
            <el-input
              v-model="productForm.productName"
              :disabled="!canEditProduct"
              maxlength="128"
              show-word-limit
              placeholder="登录页与顶栏显示名称"
            />
          </el-form-item>
          <el-form-item label="产品版本">
            <el-input
              v-model="productForm.productVersion"
              :disabled="!canEditProduct"
              maxlength="32"
              placeholder="如 2.0.0"
            />
          </el-form-item>
          <el-form-item label="产品简介">
            <el-input
              v-model="productForm.productIntro"
              :disabled="!canEditProduct"
              type="textarea"
              :rows="3"
              maxlength="500"
              show-word-limit
              placeholder="登录页副文案"
            />
          </el-form-item>
        </el-form>
        <p v-if="!canEditProduct" class="hint">当前账号无修改权限，仅可查看。</p>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head">
            <span>产品 Logo</span>
          </div>
        </template>
        <div class="logo-row">
          <div class="logo-preview">
            <img v-if="logoPreview" :src="logoPreview" alt="logo" />
            <span v-else class="logo-placeholder">暂无 Logo</span>
          </div>
          <div class="logo-actions">
            <el-upload
              v-if="can('system.config.uploadLogo')"
              :show-file-list="false"
              :auto-upload="false"
              accept=".png,.jpg,.jpeg,.gif,.webp"
              :on-change="onLogoPicked"
            >
              <el-button type="primary" :loading="uploadingLogo">上传 / 更换 Logo</el-button>
            </el-upload>
            <p class="hint">png / jpg / gif / webp，不超过 2MB</p>
          </div>
        </div>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head">
            <span>对象存储</span>
          </div>
        </template>
        <p class="store-status">{{ cfg?.objectStoreOk ? '对象存储：通' : '对象存储：不通' }}</p>
      </el-card>

      <el-card shadow="never" class="proto-card license-card">
        <template #header>
          <div class="card-head">
            <span>产品授权</span>
            <el-tag :type="licenseTagType" size="small">{{ licenseStatusLabel }}</el-tag>
          </div>
        </template>
        <el-descriptions :column="1" border class="license-desc">
          <el-descriptions-item label="当前授权码">{{ cfg?.licenseKeyMasked || '—' }}</el-descriptions-item>
          <el-descriptions-item label="授权单位">{{ cfg?.licenseOrg || '—' }}</el-descriptions-item>
          <el-descriptions-item label="到期日">{{ cfg?.licenseExpireAt || '—' }}</el-descriptions-item>
          <el-descriptions-item label="最近更新">{{ formatDateTime(cfg?.licenseUpdatedAt) }}</el-descriptions-item>
        </el-descriptions>
        <div v-if="can('system.config.license')" class="license-actions">
          <el-upload
            :show-file-list="false"
            :auto-upload="false"
            accept=".lic,.txt"
            :on-change="onLicensePicked"
          >
            <el-button type="primary" :loading="importingLicense">导入授权文件</el-button>
          </el-upload>
        </div>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, type UploadFile } from 'element-plus'
import {
  getSystemConfig,
  importSystemLicense,
  updateSystemProductInfo,
  uploadSystemLogo,
  type SystemConfig,
} from '@/api/system'
import { usePermission } from '@/composables/usePermission'
import { useBrandingStore } from '@/stores/branding'
import { formatDateTime } from '@/utils/datetime'

const { can } = usePermission()
const branding = useBrandingStore()

const loading = ref(false)
const savingProduct = ref(false)
const uploadingLogo = ref(false)
const importingLicense = ref(false)
const cfg = ref<SystemConfig | null>(null)
const logoPreview = ref('')
const productForm = reactive({
  productName: '',
  productVersion: '',
  productIntro: '',
})

const canEditProduct = computed(() => can('system.config.editProduct'))

const licenseStatusLabel = computed(() => {
  const s = cfg.value?.licenseStatus || 'NONE'
  if (s === 'ACTIVE') return '已授权'
  if (s === 'EXPIRED') return '已过期'
  return '未授权'
})

const licenseTagType = computed(() => {
  const s = cfg.value?.licenseStatus || 'NONE'
  if (s === 'ACTIVE') return 'success'
  if (s === 'EXPIRED') return 'danger'
  return 'info'
})

function applyConfig(data: SystemConfig) {
  cfg.value = data
  productForm.productName = data.productName || ''
  productForm.productVersion = data.productVersion || ''
  productForm.productIntro = data.productIntro || ''
  logoPreview.value = data.logoUrl ? `${data.logoUrl}?t=${Date.now()}` : ''
  branding.apply(data)
}

async function load() {
  loading.value = true
  try {
    const { data } = await getSystemConfig()
    applyConfig(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function saveProduct() {
  if (!productForm.productName.trim()) {
    ElMessage.warning('请填写产品名称')
    return
  }
  savingProduct.value = true
  try {
    const { data } = await updateSystemProductInfo({
      productName: productForm.productName.trim(),
      productVersion: productForm.productVersion.trim(),
      productIntro: productForm.productIntro,
    })
    applyConfig(data)
    ElMessage.success('已保存')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    savingProduct.value = false
  }
}

async function onLogoPicked(file: UploadFile) {
  const raw = file.raw
  if (!raw) return
  uploadingLogo.value = true
  try {
    const { data } = await uploadSystemLogo(raw)
    applyConfig(data)
    ElMessage.success('Logo 已更新')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    uploadingLogo.value = false
  }
}

async function onLicensePicked(file: UploadFile) {
  const raw = file.raw
  if (!raw) return
  importingLicense.value = true
  try {
    const { data } = await importSystemLicense(raw)
    applyConfig(data)
    ElMessage.success('授权已导入')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importingLicense.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.config-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  align-items: start;
}
.license-card {
  grid-column: 1 / -1;
}
.store-status {
  margin: 0;
  font-size: 14px;
  color: var(--text);
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.product-form {
  max-width: 520px;
}
.logo-row {
  display: flex;
  gap: 20px;
  align-items: center;
}
.logo-preview {
  width: 120px;
  height: 120px;
  border: 1px dashed var(--border);
  border-radius: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  background: var(--input-bg);
}
.logo-preview img {
  max-width: 100%;
  max-height: 100%;
  object-fit: contain;
}
.logo-placeholder {
  color: #9ca3af;
  font-size: 13px;
}
.logo-actions {
  flex: 1;
  min-width: 0;
}
.hint {
  margin: 12px 0 0;
  color: #6b7280;
  font-size: 13px;
  line-height: 1.5;
}
.license-desc {
  margin-bottom: 16px;
}
.license-actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: center;
}
@media (max-width: 960px) {
  .config-grid {
    grid-template-columns: 1fr;
  }
}
</style>
