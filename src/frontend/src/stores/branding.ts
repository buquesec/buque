import { defineStore } from 'pinia'
import { ref } from 'vue'
import { getBranding, type SystemBranding } from '@/api/system'

export const useBrandingStore = defineStore('branding', () => {
  const productName = ref('补阙')
  const productVersion = ref('2.0.0')
  const productIntro = ref('')
  const logoUrl = ref<string | null>(null)
  const licenseStatus = ref('NONE')
  const licenseValid = ref(true)
  const licenseExpireAt = ref<string | null>(null)
  const loaded = ref(false)

  function apply(data: Partial<SystemBranding>) {
    if (data.productName) productName.value = data.productName
    if (typeof document !== 'undefined' && productName.value) {
      document.title = productName.value
    }
    if (data.productVersion) productVersion.value = data.productVersion
    if (data.productIntro != null) productIntro.value = data.productIntro
    logoUrl.value = data.logoUrl
      ? `${data.logoUrl}${data.logoUrl.includes('?') ? '&' : '?'}t=${Date.now()}`
      : null
    if (data.licenseStatus != null) licenseStatus.value = data.licenseStatus
    if (data.licenseValid != null) licenseValid.value = data.licenseValid
    if (data.licenseExpireAt !== undefined) licenseExpireAt.value = data.licenseExpireAt ?? null
    loaded.value = true
  }

  async function load() {
    try {
      const { data } = await getBranding()
      apply(data)
    } catch {
      loaded.value = true
    }
  }

  return {
    productName,
    productVersion,
    productIntro,
    logoUrl,
    licenseStatus,
    licenseValid,
    licenseExpireAt,
    loaded,
    apply,
    load,
  }
})
