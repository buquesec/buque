<template>
  <div class="page">
    <div class="page-topbar">
      <h1>账号与密码</h1>
    </div>
    <el-card shadow="never" class="proto-card" style="max-width: 520px">
      <el-alert
        v-if="user.me?.mustChangePassword"
        type="warning"
        :closable="false"
        show-icon
        title="请先修改密码后再使用系统"
        style="margin-bottom: 16px"
      />
      <el-descriptions :column="1" border style="margin-bottom: 20px">
        <el-descriptions-item label="登录名">{{ user.username }}</el-descriptions-item>
        <el-descriptions-item label="显示名">{{ user.displayName }}</el-descriptions-item>
        <el-descriptions-item label="角色">{{ (user.roleNames.length ? user.roleNames : user.roles).join('、') || '-' }}</el-descriptions-item>
      </el-descriptions>

      <h3 style="margin: 0 0 12px; font-size: 15px">修改密码</h3>
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="原密码">
          <el-input v-model="form.oldPassword" type="password" show-password />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="form.newPassword" type="password" show-password />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="form.confirm" type="password" show-password />
        </el-form-item>
        <el-form-item>
          <el-button
            v-if="canChange"
            type="primary"
            :loading="saving"
            @click="save"
          >保存新密码</el-button>
        </el-form-item>
      </el-form>
      <p class="hint">{{ hint }}</p>
      <p class="hint" style="margin-top: 12px">调用密钥由平台管理员发放，本页不能创建。</p>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useUserStore } from '@/stores/user'
import { useRouter } from 'vue-router'
import { usePermission } from '@/composables/usePermission'
import { getPasswordPolicy } from '@/api/system'

const user = useUserStore()
const { can } = usePermission()
const router = useRouter()
const saving = ref(false)
const policyHint = ref('')
const form = reactive({
  oldPassword: '',
  newPassword: '',
  confirm: '',
})

const canChange = computed(() => can('system.account.password') || !!user.me?.mustChangePassword)
const hint = computed(() => {
  const rule = policyHint.value || user.me?.passwordPolicyHint
  const cycle = user.me?.passwordExpiresAt
    ? ` 当前密码将于 ${user.me.passwordExpiresAt.replace('T', ' ').slice(0, 16)} 到期。`
    : ''
  return (rule ? `密码要求：${rule}。` : '初始密码为 Vuln@2026。') + cycle + '修改后请使用新密码重新登录。'
})

async function save() {
  if (!form.oldPassword || !form.newPassword) {
    ElMessage.warning('请填写完整')
    return
  }
  if (form.newPassword !== form.confirm) {
    ElMessage.warning('两次输入的新密码不一致')
    return
  }
  saving.value = true
  try {
    await user.updatePassword(form.oldPassword, form.newPassword)
    ElMessage.success('密码已修改，请重新登录')
    await user.logout()
    router.replace('/login')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  try {
    const { data } = await getPasswordPolicy()
    policyHint.value = data.hint || ''
  } catch {
    // optional
  }
})
</script>

<style scoped>
.hint {
  margin: 0;
  font-size: 12px;
  color: #656d76;
}
</style>
