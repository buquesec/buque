<template>
  <div class="page">
    <div class="page-topbar">
      <h1>大模型配置</h1>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <template #header>
          <div class="card-head">
            <span>接口与鉴权</span>
            <div class="prompt-actions">
              <el-button
                v-if="canEdit"
                :loading="testing"
                @click="testConn"
              >测试连通</el-button>
              <el-button
                v-if="canEdit"
                type="primary"
                :loading="saving"
                @click="saveConn"
              >保存</el-button>
            </div>
          </div>
        </template>
        <el-alert
          type="info"
          :closable="false"
          show-icon
          title="启用后，漏洞详情显示「AI解读」，监管漏洞显示「通报提取」。写入前须人工确认。"
          style="margin-bottom: 12px"
        />
        <el-form label-width="120px" class="conn-form">
          <el-form-item label="启用">
            <el-switch v-model="form.enabled" :disabled="!canEdit" />
            <el-tag v-if="cfg?.ready" type="success" size="small" style="margin-left: 8px">已接通</el-tag>
            <el-tag v-else size="small" type="info" style="margin-left: 8px">未接通</el-tag>
          </el-form-item>
          <el-form-item label="接口地址" required>
            <el-input
              v-model="form.baseUrl"
              :disabled="!canEdit"
              placeholder="https://api.openai.com/v1 或网关根地址 / 完整 /chat/completions"
            />
          </el-form-item>
          <el-form-item v-if="cfg?.resolvedEndpoint" label="实际请求">
            <span class="endpoint">{{ cfg.resolvedEndpoint }}</span>
          </el-form-item>
          <el-form-item label="模型">
            <el-input v-model="form.model" :disabled="!canEdit" placeholder="gpt-4o-mini / deepseek-chat / qwen-plus" />
          </el-form-item>
          <el-form-item label="鉴权方式">
            <el-radio-group v-model="form.authType" :disabled="!canEdit">
              <el-radio-button value="BEARER">Bearer Token</el-radio-button>
              <el-radio-button value="API_KEY">api-key 头（Azure 等）</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="API Key">
            <el-input
              v-model="form.apiKey"
              :disabled="!canEdit"
              type="password"
              show-password
              :placeholder="cfg?.apiKeyConfigured ? '已配置，留空则不修改' : '网关或模型厂商密钥'"
            />
          </el-form-item>
          <el-form-item label="额外请求头">
            <el-input
              v-model="form.extraHeaders"
              :disabled="!canEdit"
              type="textarea"
              :rows="3"
              placeholder='网关需要时填写 JSON，例如 {"X-Gateway-Key":"..."}'
            />
          </el-form-item>
        </el-form>
        <p class="hint">
          也可用环境变量 VULN_AI_BASE_URL / VULN_AI_API_KEY / VULN_AI_MODEL / VULN_AI_AUTH_TYPE。
          当前掩码：{{ cfg?.apiKeyMasked || '未配置' }}
          <span v-if="testMsg"> · 最近测试：{{ testMsg }}</span>
        </p>
        <p v-if="!canEdit" class="hint">当前账号无修改权限，仅可查看。</p>
      </el-card>

      <el-card shadow="never" class="proto-card" style="margin-top: 16px">
        <template #header>
          <div class="card-head">
            <span>提示词</span>
            <el-button
              v-if="canEdit"
              type="primary"
              :disabled="!hasAddableType"
              @click="openCreate"
            >新增条目</el-button>
          </div>
        </template>
        <el-alert
          type="info"
          :closable="false"
          show-icon
          title="未单独配置的漏洞类型，使用「漏洞AI解读」。"
          style="margin-bottom: 12px"
        />
        <el-table
          :data="promptItems"
          stripe
          highlight-current-row
          class="prompt-table"
          empty-text="暂无提示词"
          @row-click="openEdit"
        >
          <el-table-column prop="name" label="名称" min-width="200" />
          <el-table-column prop="purposeName" label="用途" width="140" />
          <el-table-column label="适用类型" width="140">
            <template #default="{ row }">{{ row.builtin ? '通用默认' : row.sourceTypeName }}</template>
          </el-table-column>
          <el-table-column label="状态" width="160">
            <template #default="{ row }">
              <el-tag v-if="row.builtin" size="small" effect="plain">预置</el-tag>
              <el-tag v-else size="small" type="success" effect="plain">类型专用</el-tag>
              <el-tag v-if="row.customized" size="small" type="warning" effect="plain" style="margin-left: 4px">已改</el-tag>
            </template>
          </el-table-column>
          <el-table-column v-if="canEdit" label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="修改" :icon="EditPen" @click="openEdit(row)" />
                <RowOp tip="恢复默认" :icon="RefreshLeft" :loading="resettingId === row.id" @click="resetItem(row)" />
                <RowOp
                  :tip="row.builtin ? '内置项不能删除' : '删除'"
                  :icon="Delete"
                  type="danger"
                  :disabled="!!row.builtin"
                  :loading="deletingId === row.id"
                  @click="removeItem(row)"
                />
              </div>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </div>

    <el-dialog
      v-model="dialogVisible"
      :title="editing?.id ? '修改提示词' : '新增提示词条目'"
      width="760px"
      destroy-on-close
      class="prompt-dialog"
    >
      <el-form label-width="110px">
        <el-form-item v-if="!editing?.id" label="用途" required>
          <el-select v-model="createForm.purposeCode" style="width: 100%" @change="onCreatePurposeChange">
            <el-option
              v-for="p in addablePurposes"
              :key="p.code"
              :label="p.name"
              :value="p.code"
            />
          </el-select>
        </el-form-item>
        <el-form-item v-if="!editing?.id" label="适用类型" required>
          <el-select v-model="createForm.sourceTypeId" style="width: 100%" @change="fillRecommendedForCreate">
            <el-option
              v-for="t in availableTypes"
              :key="t.id"
              :label="t.name"
              :value="t.id"
            />
          </el-select>
          <p v-if="!availableTypes.length" class="hint">当前用途下已有类型均已配置，可先修改已有条目。</p>
        </el-form-item>
        <el-form-item v-if="editing?.id" label="条目">
          <span>{{ editing.name }}</span>
        </el-form-item>
        <el-form-item label="系统提示词">
          <el-input
            v-model="promptForm.systemPrompt"
            type="textarea"
            :rows="8"
            :disabled="!canEdit"
            placeholder="角色、输出格式、约束"
          />
        </el-form-item>
        <el-form-item label="用户提示词">
          <el-input
            v-model="promptForm.userTemplate"
            type="textarea"
            :rows="8"
            :disabled="!canEdit"
            placeholder="发给模型的用户侧内容，可用下方占位符，调用时替换成实际数据"
          />
          <el-button
            v-if="canEdit && activeRecommended.user"
            link
            type="primary"
            @click="applyRecommended"
          >填入推荐内容</el-button>
        </el-form-item>
        <el-form-item label="可用占位符">
          <div class="placeholder-row">
            <el-tag
              v-for="ph in activePlaceholders"
              :key="ph.key"
              size="small"
              class="placeholder-tag"
              @click="insertPlaceholder(ph.key)"
            >{{ ph.label }} · {{ placeholderToken(ph.key) }}</el-tag>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button
          v-if="canEdit"
          type="primary"
          :loading="savingPrompt"
          :disabled="!canSaveDialog"
          @click="saveDialog"
        >保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, EditPen, RefreshLeft } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  createAiPrompt,
  deleteAiPrompt,
  getAiConfig,
  listAiPrompts,
  resetAiPrompt,
  testAiConfig,
  updateAiConfig,
  updateAiPrompt,
  type AiPromptItem,
  type AiPromptPurpose,
  type AiPromptSourceType,
  type AiProviderConfig,
} from '@/api/ai'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()
const canEdit = computed(() => can('system.ai-config.edit') || can('system.config.editProduct'))

const loading = ref(false)
const saving = ref(false)
const testing = ref(false)
const cfg = ref<AiProviderConfig | null>(null)
const testMsg = ref('')
const form = reactive({
  enabled: false,
  baseUrl: '',
  model: 'gpt-4o-mini',
  authType: 'BEARER' as 'BEARER' | 'API_KEY',
  apiKey: '',
  extraHeaders: '',
})

const promptItems = ref<AiPromptItem[]>([])
const purposes = ref<AiPromptPurpose[]>([])
const sourceTypes = ref<AiPromptSourceType[]>([])
const dialogVisible = ref(false)
const editing = ref<AiPromptItem | null>(null)
const savingPrompt = ref(false)
const resettingId = ref('')
const deletingId = ref('')
const createForm = reactive({
  purposeCode: 'INTERPRET',
  sourceTypeId: undefined as number | undefined,
})
const promptForm = reactive({
  systemPrompt: '',
  userTemplate: '',
})

const addablePurposes = computed(() => purposes.value.filter((p) => p.supportsSourceTypes))
const availableTypes = computed(() => unusedTypesFor(createForm.purposeCode))
const hasAddableType = computed(() =>
  addablePurposes.value.some((p) => unusedTypesFor(p.code).length > 0),
)
const canSaveDialog = computed(() => {
  if (!promptForm.systemPrompt.trim() || !promptForm.userTemplate.trim()) return false
  if (editing.value?.id) return true
  return !!createForm.purposeCode && createForm.sourceTypeId != null
})
const activePlaceholders = computed(() => {
  if (editing.value) return editing.value.placeholders || []
  const type = selectedCreateType()
  if (type?.placeholders?.length) return type.placeholders
  return promptItems.value.find((i) => i.purposeCode === createForm.purposeCode && i.builtin)?.placeholders || []
})
const activeRecommended = computed(() => {
  if (editing.value) {
    return {
      system: editing.value.recommendedSystemPrompt || '',
      user: editing.value.recommendedUserTemplate || '',
    }
  }
  const type = selectedCreateType()
  const builtin = promptItems.value.find((i) => i.purposeCode === createForm.purposeCode && i.builtin)
  return {
    system: type?.recommendedSystemPrompt || builtin?.recommendedSystemPrompt || '',
    user: type?.recommendedUserTemplate || builtin?.recommendedUserTemplate || '',
  }
})

function unusedTypesFor(purposeCode: string) {
  const used = new Set(
    promptItems.value
      .filter((i) => i.purposeCode === purposeCode && i.sourceTypeId != null)
      .map((i) => i.sourceTypeId as number),
  )
  return sourceTypes.value.filter((t) => !used.has(t.id))
}

function selectedCreateType() {
  return sourceTypes.value.find((t) => t.id === createForm.sourceTypeId)
}

function applyCfg(data: AiProviderConfig) {
  cfg.value = data
  form.enabled = !!data.enabled
  form.baseUrl = data.baseUrl || ''
  form.model = data.model || 'gpt-4o-mini'
  form.authType = data.authType === 'API_KEY' ? 'API_KEY' : 'BEARER'
  form.apiKey = ''
  form.extraHeaders = data.extraHeaders || ''
}

function applyCatalog(data: { items?: AiPromptItem[]; purposes?: AiPromptPurpose[]; sourceTypes?: AiPromptSourceType[] }) {
  promptItems.value = data.items || []
  purposes.value = data.purposes || []
  sourceTypes.value = data.sourceTypes || []
}

function connBody() {
  const body: {
    enabled: boolean
    baseUrl: string
    model: string
    authType: string
    extraHeaders: string
    apiKey?: string
  } = {
    enabled: form.enabled,
    baseUrl: form.baseUrl.trim(),
    model: form.model.trim() || 'gpt-4o-mini',
    authType: form.authType,
    extraHeaders: form.extraHeaders.trim(),
  }
  if (form.apiKey.trim()) {
    body.apiKey = form.apiKey.trim()
  }
  return body
}

async function load() {
  loading.value = true
  try {
    const [ai, promptRes] = await Promise.all([getAiConfig(), listAiPrompts()])
    applyCfg(ai.data)
    applyCatalog(promptRes.data || { items: [], purposes: [], sourceTypes: [] })
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function saveConn() {
  if (form.enabled && !form.baseUrl.trim()) {
    ElMessage.warning('启用时请填写接口地址')
    return
  }
  saving.value = true
  try {
    const { data } = await updateAiConfig(connBody())
    applyCfg(data)
    ElMessage.success(
      !data.enabled
        ? '已保存，大模型功能已关闭'
        : data.ready
          ? '已保存，大模型已接通'
          : '已保存，请补全接口与密钥后才能使用AI解读',
    )
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function testConn() {
  if (!form.baseUrl.trim() || !form.model.trim()) {
    ElMessage.warning('请填写接口地址和模型')
    return
  }
  if (!form.apiKey.trim() && !cfg.value?.apiKeyConfigured) {
    ElMessage.warning('请填写 API Key')
    return
  }
  testing.value = true
  testMsg.value = ''
  try {
    const { data } = await testAiConfig(connBody())
    testMsg.value = `${data.ok ? '成功' : '失败'}（${data.latencyMs ?? '-'} ms）${data.message ? ' · ' + data.message : ''}`
    if (data.ok) {
      ElMessage.success(data.message || '已连通')
    } else {
      ElMessage.error(data.message || '连通失败')
    }
  } catch (e) {
    testMsg.value = (e as Error).message
    ElMessage.error((e as Error).message)
  } finally {
    testing.value = false
  }
}

function placeholderToken(key: string) {
  return `{{${key}}}`
}

function insertPlaceholder(key: string) {
  if (!canEdit.value) return
  const token = `{{${key}}}`
  promptForm.userTemplate = promptForm.userTemplate
    ? `${promptForm.userTemplate.trimEnd()}\n${token}`
    : token
}

function applyRecommended() {
  const rec = activeRecommended.value
  if (rec.system) promptForm.systemPrompt = rec.system
  if (rec.user) promptForm.userTemplate = rec.user
}

function openCreate() {
  editing.value = null
  createForm.purposeCode = addablePurposes.value[0]?.code || 'INTERPRET'
  createForm.sourceTypeId = availableTypes.value[0]?.id
  promptForm.systemPrompt = ''
  promptForm.userTemplate = ''
  fillRecommendedForCreate()
  dialogVisible.value = true
}

function onCreatePurposeChange() {
  createForm.sourceTypeId = availableTypes.value[0]?.id
  fillRecommendedForCreate()
}

function fillRecommendedForCreate() {
  const rec = activeRecommended.value
  const builtin = promptItems.value.find((i) => i.purposeCode === createForm.purposeCode && i.builtin)
  promptForm.systemPrompt = rec.system || builtin?.systemPrompt || ''
  promptForm.userTemplate = rec.user || builtin?.userTemplate || ''
}

function openEdit(row: AiPromptItem) {
  editing.value = row
  promptForm.systemPrompt = row.systemPrompt || ''
  promptForm.userTemplate = row.userTemplate || ''
  dialogVisible.value = true
}

async function saveDialog() {
  if (!canSaveDialog.value) {
    ElMessage.warning('请填写完整后再保存')
    return
  }
  savingPrompt.value = true
  try {
    if (editing.value?.id) {
      const { data } = await updateAiPrompt(
        editing.value.purposeCode,
        {
          systemPrompt: promptForm.systemPrompt,
          userTemplate: promptForm.userTemplate,
        },
        editing.value.sourceTypeId ?? null,
      )
      applyCatalog(data)
      ElMessage.success('已保存')
    } else if (createForm.sourceTypeId != null) {
      const { data } = await createAiPrompt({
        purposeCode: createForm.purposeCode,
        sourceTypeId: createForm.sourceTypeId,
        systemPrompt: promptForm.systemPrompt,
        userTemplate: promptForm.userTemplate,
      })
      applyCatalog(data)
      ElMessage.success('已新增条目')
    }
    dialogVisible.value = false
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    savingPrompt.value = false
  }
}

async function resetItem(row: AiPromptItem) {
  await ElMessageBox.confirm(`将「${row.name}」恢复为推荐默认内容？`, '恢复默认', { type: 'warning' })
  resettingId.value = row.id
  try {
    const { data } = await resetAiPrompt(row.purposeCode, row.sourceTypeId ?? null)
    applyCatalog(data)
    ElMessage.success('已恢复默认')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    resettingId.value = ''
  }
}

async function removeItem(row: AiPromptItem) {
  if (row.builtin || row.sourceTypeId == null) return
  await ElMessageBox.confirm(`删除「${row.name}」后，该类型将重新沿用通用默认。`, '删除条目', { type: 'warning' })
  deletingId.value = row.id
  try {
    const { data } = await deleteAiPrompt(row.purposeCode, row.sourceTypeId)
    applyCatalog(data)
    ElMessage.success('已删除')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    deletingId.value = ''
  }
}

onMounted(load)
</script>

<style scoped>
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.prompt-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
.conn-form {
  max-width: 880px;
}
.endpoint {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  word-break: break-all;
  color: var(--el-text-color-regular);
}
.hint {
  margin: 8px 0 0;
  color: #6b7280;
  font-size: 13px;
  line-height: 1.5;
}
.placeholder-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.placeholder-tag {
  cursor: pointer;
}
.prompt-table {
  cursor: pointer;
}
</style>
