import { ref } from 'vue'
import { getAiStatus } from '@/api/ai'

const aiEnabled = ref(false)
let inflight: Promise<void> | null = null

export function useAiFeature() {
  async function loadAiFeature() {
    if (inflight) {
      return inflight
    }
    inflight = (async () => {
      try {
        const { data } = await getAiStatus()
        aiEnabled.value = !!data.enabled
      } catch {
        aiEnabled.value = false
      } finally {
        inflight = null
      }
    })()
    return inflight
  }

  void loadAiFeature()
  return { aiEnabled, loadAiFeature }
}
