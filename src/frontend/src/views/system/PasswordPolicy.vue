<template>
  <div class="page">
    <div class="page-topbar">
      <h1>密码策略管理</h1>
      <el-button
        v-if="canEdit"
        type="primary"
        :loading="saving"
        @click="save"
      >保存</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head"><span>密码复杂度</span></div>
        </template>
        <el-form label-width="140px" class="policy-form">
          <el-form-item label="最小长度" required>
            <el-input-number
              v-model="form.minLength"
              :min="6"
              :max="32"
              :disabled="!canEdit"
            />
            <span class="unit">位（6–32）</span>
          </el-form-item>
          <el-form-item label="必须包含">
            <el-checkbox v-model="form.requireUpper" :disabled="!canEdit">大写字母</el-checkbox>
            <el-checkbox v-model="form.requireLower" :disabled="!canEdit">小写字母</el-checkbox>
            <el-checkbox v-model="form.requireDigit" :disabled="!canEdit">数字</el-checkbox>
            <el-checkbox v-model="form.requireSpecial" :disabled="!canEdit">特殊字符</el-checkbox>
          </el-form-item>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card" style="margin-top: 16px">
        <template #header>
          <div class="card-head"><span>会话超时</span></div>
        </template>
        <el-form label-width="140px" class="policy-form">
          <el-form-item label="空闲超时" required>
            <el-input-number
              v-model="form.idleTimeoutMinutes"
              :min="5"
              :max="1440"
              :step="5"
              :disabled="!canEdit"
            />
            <span class="unit">分钟（无操作后需重新登录）</span>
          </el-form-item>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card" style="margin-top: 16px">
        <template #header>
          <div class="card-head"><span>密码更换周期</span></div>
        </template>
        <el-form label-width="140px" class="policy-form">
          <el-form-item label="定期更换">
            <el-switch v-model="expireEnabled" :disabled="!canEdit" />
          </el-form-item>
          <el-form-item v-if="expireEnabled" label="更换周期" required>
            <el-input-number
              v-model="form.passwordExpireDays"
              :min="1"
              :max="3650"
              :disabled="!canEdit"
            />
            <span class="unit">天（到期后登录须先改密）</span>
          </el-form-item>
        </el-form>
        <p v-if="!canEdit" class="hint">当前账号无修改权限，仅可查看。</p>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { getPasswordPolicy, updatePasswordPolicy } from '@/api/system'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()
const canEdit = computed(() => can('system.password-policy.edit'))

const loading = ref(false)
const saving = ref(false)
const expireEnabled = ref(false)
const form = reactive({
  minLength: 8,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSpecial: true,
  idleTimeoutMinutes: 30,
  maxLifetimeMinutes: 480,
  passwordExpireDays: 90,
})

async function load() {
  loading.value = true
  try {
    const { data } = await getPasswordPolicy()
    form.minLength = data.minLength
    form.requireUpper = data.requireUpper
    form.requireLower = data.requireLower
    form.requireDigit = data.requireDigit
    form.requireSpecial = data.requireSpecial
    form.idleTimeoutMinutes = data.idleTimeoutMinutes
    form.maxLifetimeMinutes = data.maxLifetimeMinutes
    expireEnabled.value = data.passwordExpireDays > 0
    form.passwordExpireDays = data.passwordExpireDays > 0 ? data.passwordExpireDays : 90
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function save() {
  saving.value = true
  try {
    const { data } = await updatePasswordPolicy({
      minLength: form.minLength,
      requireUpper: form.requireUpper,
      requireLower: form.requireLower,
      requireDigit: form.requireDigit,
      requireSpecial: form.requireSpecial,
      idleTimeoutMinutes: form.idleTimeoutMinutes,
      maxLifetimeMinutes: Math.max(form.maxLifetimeMinutes, form.idleTimeoutMinutes),
      passwordExpireDays: expireEnabled.value ? form.passwordExpireDays : 0,
    })
    form.maxLifetimeMinutes = data.maxLifetimeMinutes
    expireEnabled.value = data.passwordExpireDays > 0
    if (data.passwordExpireDays > 0) form.passwordExpireDays = data.passwordExpireDays
    ElMessage.success('已保存')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.page-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.policy-form {
  max-width: 760px;
}
.unit {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.hint {
  margin: 0;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.6;
}
</style>
