<template>
  <div class="login-page">
    <div class="login-card">
      <div class="login-brand-row">
        <img class="login-logo" :src="branding.logoUrl || '/logo.png'" alt="" />
        <div>
          <div class="login-brand">{{ branding.productName }}</div>
          <div class="login-ver">版本 {{ branding.productVersion }}</div>
        </div>
      </div>

      <template v-if="!branding.loaded">
        <p class="login-sub">加载中…</p>
      </template>

      <template v-else>
        <el-alert
          v-if="timeoutHint"
          class="license-alert"
          type="warning"
          :closable="false"
          show-icon
          title="会话已超时，请重新登录"
        />
        <p class="login-sub">{{ branding.productIntro || '请使用用户名或邮箱登录' }}</p>
        <el-form :model="form" @submit.prevent="onSubmit">
          <el-form-item>
            <el-input v-model="form.username" placeholder="用户名 / 邮箱" size="large" autocomplete="username" />
          </el-form-item>
          <el-form-item>
            <el-input
              v-model="form.password"
              type="password"
              placeholder="密码"
              size="large"
              show-password
              autocomplete="current-password"
              @keyup.enter="onSubmit"
            />
          </el-form-item>
          <el-form-item v-if="showCaptcha">
            <div class="captcha-row">
              <el-input
                v-model="form.captchaCode"
                placeholder="验证码"
                size="large"
                autocomplete="off"
                @keyup.enter="onSubmit"
              />
              <img
                v-if="captchaImage"
                class="captcha-img"
                :src="captchaImage"
                alt="验证码"
                title="点击刷新"
                @click="refreshCaptcha"
              />
            </div>
          </el-form-item>
          <el-button type="primary" class="login-btn" size="large" :loading="loading" @click="onSubmit">
            登录
          </el-button>
        </el-form>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { fetchCaptcha } from '@/api/auth'
import { firstAllowedPath } from '@/router'
import { useBrandingStore } from '@/stores/branding'
import { useUserStore } from '@/stores/user'

const user = useUserStore()
const branding = useBrandingStore()
const router = useRouter()
const route = useRoute()
const loading = ref(false)
const showCaptcha = ref(sessionStorage.getItem('vuln.needCaptcha') === '1')
const captchaImage = ref('')
const captchaId = ref('')
const form = reactive({
  username: '',
  password: '',
  captchaCode: '',
})

const timeoutHint = computed(() => route.query.reason === 'timeout')

async function refreshCaptcha() {
  try {
    const { data } = await fetchCaptcha(form.username.trim())
    captchaId.value = data.captchaId
    captchaImage.value = data.imageBase64
    form.captchaCode = ''
    if (data.required || data.locked) {
      showCaptcha.value = true
      sessionStorage.setItem('vuln.needCaptcha', '1')
    }
  } catch {
    ElMessage.error('验证码加载失败，请稍后重试')
  }
}

async function onSubmit() {
  if (!form.username || !form.password) {
    ElMessage.warning('请输入用户名/邮箱和密码')
    return
  }
  if (showCaptcha.value && !form.captchaCode.trim()) {
    ElMessage.warning('请输入验证码')
    return
  }
  loading.value = true
  try {
    await user.login(form.username.trim(), form.password, {
      captchaId: captchaId.value,
      captchaCode: form.captchaCode.trim(),
    })
    sessionStorage.removeItem('vuln.needCaptcha')
    showCaptcha.value = false
    if (user.me?.mustChangePassword) {
      ElMessage.warning('请先修改密码')
      await router.replace('/system/account')
      return
    }
    const redirect = (route.query.redirect as string) || ''
    const dest =
      redirect.startsWith('/') && !redirect.startsWith('/login')
        ? redirect
        : firstAllowedPath(user.me?.menus)
    await router.replace(dest)
  } catch (e) {
    const err = e as Error & { captchaRequired?: boolean; locked?: boolean }
    ElMessage.error(err.message)
    showCaptcha.value = true
    sessionStorage.setItem('vuln.needCaptcha', '1')
    await refreshCaptcha()
    await branding.load()
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  branding.load()
  if (showCaptcha.value) {
    refreshCaptcha()
  }
})
</script>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--bg);
  padding: 24px;
}
.login-card {
  width: 100%;
  max-width: 400px;
  background: var(--chrome);
  border: 1px solid var(--border);
  padding: 32px 28px 24px;
}
.login-brand-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 8px;
}
.login-logo {
  width: 48px;
  height: 48px;
  object-fit: cover;
  border-radius: 10px;
}
.login-brand {
  font-size: 22px;
  font-weight: 700;
  color: var(--text);
}
.login-ver {
  margin-top: 2px;
  font-size: 12px;
  color: var(--muted);
}
.login-sub {
  margin: 0 0 20px;
  color: var(--muted);
  font-size: 14px;
  line-height: 1.5;
}
.license-alert {
  margin: 12px 0 16px;
}
.login-btn {
  width: 100%;
}
.captcha-row {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
}
.captcha-img {
  height: 40px;
  width: 128px;
  object-fit: cover;
  border-radius: 6px;
  border: 1px solid var(--border);
  cursor: pointer;
  flex-shrink: 0;
  background: var(--chrome);
}
</style>
