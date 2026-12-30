<template>
  <el-drawer
    :model-value="visible"
    title="修改漏洞信息"
    direction="rtl"
    :size="showScaFields ? '560px' : '480px'"
    destroy-on-close
    class="vuln-edit-drawer"
    @close="emit('update:visible', false)"
  >
    <el-form ref="formRef" :model="form" :rules="rules" label-width="120px" v-loading="loading">
      <el-form-item label="标题" prop="title">
        <el-input v-model="form.title" placeholder="漏洞标题" />
      </el-form-item>
      <el-form-item label="标签">
        <el-select
          v-model="form.tagIds"
          class="tag-select"
          multiple
          filterable
          allow-create
          default-first-option
          placeholder="选择或输入新标签"
          style="width: 100%"
          @change="onTagsChange"
        >
          <template #prefix>
            <span
              v-for="id in form.tagIds"
              :key="id"
              class="picked-tag"
              :style="tagChipStyle(colorOf(id))"
              @click.stop
            >
              {{ nameOf(id) }}
              <i class="picked-x" @click.stop="removeTag(id)">×</i>
            </span>
          </template>
          <el-option v-for="t in tagOptions" :key="t.id" :label="t.name" :value="t.id">
            <span class="tag-dot" :style="{ background: t.color }" />
            {{ t.name }}
          </el-option>
        </el-select>
      </el-form-item>
      <el-form-item label="严重级别" prop="severityLevel">
        <el-select v-model="form.severityLevel" style="width: 100%">
          <el-option v-for="o in severityOptions" :key="o.value" :label="o.label" :value="o.value" />
        </el-select>
      </el-form-item>
      <el-form-item label="第三方编号">
        <el-input v-model="form.vendorVulnId" />
      </el-form-item>
      <el-form-item label="CVE">
        <el-input v-model="form.cveId" />
      </el-form-item>
      <el-form-item label="CWE">
        <el-input v-model="form.cweId" placeholder="如 CWE-89" />
      </el-form-item>
      <el-form-item label="CVSS 评分">
        <el-input-number v-model="form.cvssScore" :min="0" :max="10" :step="0.1" :precision="1" style="width: 100%" />
      </el-form-item>
      <el-form-item label="CVSS 向量">
        <el-input v-model="form.cvssVector" />
      </el-form-item>
      <el-form-item label="漏洞类型">
        <el-input v-model="form.vulnType" />
      </el-form-item>
      <el-form-item v-if="!showScaFields" label="受影响组件">
        <el-input v-model="form.affectedComponent" />
      </el-form-item>
      <el-form-item label="发现位置">
        <el-input v-model="form.location" />
      </el-form-item>
      <template v-if="!showScaFields">
        <el-form-item label="协议">
          <el-input v-model="form.protocol" placeholder="如 HTTPS" />
        </el-form-item>
        <el-form-item label="请求方法">
          <el-input v-model="form.requestMethod" placeholder="如 GET" />
        </el-form-item>
        <el-form-item label="端口">
          <el-input-number v-model="form.port" :min="1" :max="65535" controls-position="right" style="width: 100%" />
        </el-form-item>
      </template>

      <template v-if="showScaFields">
        <div class="form-section-title">开源组件信息</div>
        <el-form-item label="组件名称" prop="componentName">
          <el-input v-model="form.componentName" placeholder="SCA 场景建议填写" />
        </el-form-item>
        <el-form-item label="受影响版本范围">
          <el-input v-model="form.affectedVersionRange" placeholder="如 >=1.0.0,<1.2.3" />
        </el-form-item>
        <el-form-item label="修复版本">
          <el-input v-model="form.fixedVersion" />
        </el-form-item>
        <el-form-item label="依赖层级">
          <el-select v-model="form.dependencyScope" clearable style="width: 100%">
            <el-option label="直接依赖" value="DIRECT" />
            <el-option label="传递依赖" value="TRANSITIVE" />
          </el-select>
        </el-form-item>
        <el-form-item label="CPE">
          <el-input v-model="form.cpe" />
        </el-form-item>
        <el-form-item label="GHSA">
          <el-input v-model="form.ghsaId" />
        </el-form-item>
        <el-form-item label="OSV">
          <el-input v-model="form.osvId" />
        </el-form-item>
        <el-form-item label="披露时间">
          <el-date-picker
            v-model="form.publishedAt"
            type="datetime"
            value-format="YYYY-MM-DDTHH:mm:ssZ"
            style="width: 100%"
            clearable
          />
        </el-form-item>
        <el-form-item label="情报状态">
          <el-select v-model="form.vulnIntelStatus" clearable style="width: 100%">
            <el-option label="已公开" value="PUBLIC" />
            <el-option label="已修复" value="FIXED" />
            <el-option label="存在 PoC" value="HAS_POC" />
            <el-option label="在野利用" value="IN_THE_WILD" />
          </el-select>
        </el-form-item>
        <el-form-item label="攻击向量">
          <el-select v-model="form.attackVector" clearable style="width: 100%">
            <el-option label="网络 (N)" value="N" />
            <el-option label="相邻 (A)" value="A" />
            <el-option label="本地 (L)" value="L" />
            <el-option label="物理 (P)" value="P" />
          </el-select>
        </el-form-item>
      </template>

      <el-form-item label="项目资产">
        <el-select v-model="form.projectAssetId" clearable filterable style="width: 100%">
          <el-option v-for="p in projects" :key="p.id" :label="`${p.name} (${p.code})`" :value="p.id" />
        </el-select>
      </el-form-item>
      <el-form-item label="应用系统">
        <el-select v-model="form.appSystemId" clearable filterable style="width: 100%" @change="onSystemChange">
          <el-option v-for="s in systems" :key="s.id" :label="`${s.name} (${s.code})`" :value="s.id" />
        </el-select>
      </el-form-item>
      <el-form-item label="系统模块">
        <el-select v-model="form.appSubsystemId" clearable filterable style="width: 100%">
          <el-option v-for="s in filteredSubs" :key="s.id" :label="`${s.name} (${s.code})`" :value="s.id" />
        </el-select>
      </el-form-item>
      <el-form-item label="漏洞描述">
        <el-input v-model="form.description" type="textarea" :rows="3" />
      </el-form-item>
      <el-form-item label="影响分析">
        <el-input v-model="form.impact" type="textarea" :rows="2" />
      </el-form-item>
      <el-form-item label="修复建议">
        <el-input v-model="form.remediation" type="textarea" :rows="3" />
      </el-form-item>
      <el-form-item label="复现/证据">
        <el-input v-model="form.evidence" type="textarea" :rows="2" />
      </el-form-item>
      <el-form-item label="参考链接">
        <el-input v-model="form.referencesText" type="textarea" :rows="2" placeholder="每行一个链接" />
      </el-form-item>
      <CatalogFieldInputs v-model="extraFields" :fields="catalogFields" title="来源扩展字段" />
    </el-form>
    <template #footer>
      <div class="drawer-footer">
        <el-button @click="emit('update:visible', false)">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </div>
    </template>
  </el-drawer>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'
import {
  getVulnerability,
  listVulnFields,
  updateVulnerability,
  type Vulnerability,
  type VulnFieldDef,
  type VulnUpdatePayload,
} from '@/api/vuln'
import { createVulnTag, listVulnTags, type VulnTag } from '@/api/tag'
import { tagChipStyle } from '@/utils/tagStyle'
import { listAppSubsystems, listAppSystems, listProjects, type AppSubsystem, type AppSystem, type ProjectAsset } from '@/api/asset'
import CatalogFieldInputs from '@/components/vuln/CatalogFieldInputs.vue'
import { SEVERITY_OPTIONS } from '@/utils/severity'

const props = defineProps<{
  visible: boolean
  vulnId: number | null
}>()

const emit = defineEmits<{
  'update:visible': [boolean]
  saved: [Vulnerability]
}>()

const severityOptions = SEVERITY_OPTIONS
const formRef = ref<FormInstance>()
const loading = ref(false)
const saving = ref(false)
const showScaFields = ref(false)
const catalogFields = ref<VulnFieldDef[]>([])
const extraFields = ref<Record<string, unknown>>({})
const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const tagOptions = ref<VulnTag[]>([])

const form = reactive({
  title: '',
  severityLevel: 'HIGH',
  vendorVulnId: '',
  cveId: '',
  vulnType: '',
  location: '',
  cweId: '',
  cvssScore: undefined as number | undefined,
  cvssVector: '',
  affectedComponent: '',
  protocol: '',
  requestMethod: '',
  port: undefined as number | undefined,
  description: '',
  impact: '',
  remediation: '',
  evidence: '',
  referencesText: '',
  projectAssetId: undefined as number | undefined,
  appSystemId: undefined as number | undefined,
  appSubsystemId: undefined as number | undefined,
  tagIds: [] as number[],
  ghsaId: '',
  osvId: '',
  publishedAt: '' as string | undefined,
  vulnIntelStatus: '' as string | undefined,
  componentName: '',
  affectedVersionRange: '',
  fixedVersion: '',
  cpe: '',
  dependencyScope: '' as string | undefined,
  attackVector: '' as string | undefined,
})

const rules = computed<FormRules>(() => ({
  title: [{ required: true, message: '请输入标题', trigger: 'blur' }],
  severityLevel: [{ required: true, message: '请选择级别', trigger: 'change' }],
  componentName: showScaFields.value
    ? [{ required: true, message: 'SCA 漏洞请填写组件名称', trigger: 'blur' }]
    : [],
}))

const filteredSubs = computed(() => {
  if (!form.appSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === form.appSystemId)
})

function onSystemChange() {
  if (
    form.appSubsystemId != null &&
    !filteredSubs.value.some((s) => s.id === form.appSubsystemId)
  ) {
    form.appSubsystemId = undefined
  }
}

function detectSca(v: Vulnerability) {
  if (v.scaVuln === true) return true
  if ((v.sourceTypeCode || '').toUpperCase() === 'SCA') return true
  return !!(
    v.componentName ||
    v.affectedVersionRange ||
    v.fixedVersion ||
    v.cpe ||
    v.dependencyScope ||
    v.ghsaId ||
    v.osvId ||
    v.publishedAt ||
    v.vulnIntelStatus ||
    v.customFields?.purl ||
    v.customFields?.license ||
    v.customFields?.dependencyPath
  )
}

function fillForm(v: Vulnerability) {
  showScaFields.value = detectSca(v)
  form.title = v.title || ''
  form.tagIds = (v.tags || []).map((t) => t.id)
  form.severityLevel = v.severityLevel || 'HIGH'
  form.vendorVulnId = v.vendorVulnId || ''
  form.cveId = v.cveId || ''
  form.vulnType = v.vulnType || ''
  form.location = v.location || ''
  form.cweId = v.cweId || ''
  form.cvssScore = v.cvssScore
  form.cvssVector = v.cvssVector || ''
  form.affectedComponent = v.affectedComponent || ''
  form.protocol = v.protocol || ''
  form.requestMethod = v.requestMethod || ''
  form.port = v.port
  form.description = v.description || ''
  form.impact = v.impact || ''
  form.remediation = v.remediation || ''
  form.evidence = v.evidence || ''
  form.referencesText = v.referencesText || ''
  form.projectAssetId = v.projectAssetId
  form.appSystemId = v.appSystemId
  form.appSubsystemId = v.appSubsystemId
  form.ghsaId = v.ghsaId || ''
  form.osvId = v.osvId || ''
  form.publishedAt = v.publishedAt || undefined
  form.vulnIntelStatus = v.vulnIntelStatus || undefined
  form.componentName = v.componentName || v.affectedComponent || ''
  form.affectedVersionRange = v.affectedVersionRange || ''
  form.fixedVersion = v.fixedVersion || ''
  form.cpe = v.cpe || ''
  form.dependencyScope = v.dependencyScope || undefined
  form.attackVector = v.attackVector || undefined
  extraFields.value = { ...(v.customFields || {}) }
}

async function loadAssets() {
  const [p, s, sub] = await Promise.all([listProjects(), listAppSystems(), listAppSubsystems()])
  projects.value = p.data
  systems.value = s.data
  subsystems.value = sub.data
}

async function openLoad() {
  if (!props.vulnId) return
  loading.value = true
  try {
    await loadAssets()
    const { data } = await getVulnerability(props.vulnId)
    const tags = await listVulnTags(true).catch(() => ({ data: [] as VulnTag[] }))
    const map = new Map<number, VulnTag>()
    for (const t of tags.data || []) map.set(t.id, t)
    for (const t of data.tags || []) map.set(t.id, { ...t, enabled: true })
    tagOptions.value = [...map.values()]
    fillForm(data)
    try {
      const cat = await listVulnFields(data.sourceTypeCode)
      catalogFields.value = cat.data || []
    } catch {
      catalogFields.value = []
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
    emit('update:visible', false)
  } finally {
    loading.value = false
  }
}

function colorOf(id: number) {
  return tagOptions.value.find((t) => t.id === id)?.color || '#1B3A5F'
}

function nameOf(id: number) {
  return tagOptions.value.find((t) => t.id === id)?.name || String(id)
}

function removeTag(id: number) {
  form.tagIds = form.tagIds.filter((item) => item !== id)
}

async function onTagsChange(values: Array<number | string>) {
  const next: number[] = []
  for (const value of values) {
    if (typeof value === 'number') {
      next.push(value)
      continue
    }
    const name = String(value).trim()
    if (!name) continue
    const existing = tagOptions.value.find((t) => t.name.toLowerCase() === name.toLowerCase())
    if (existing) {
      next.push(existing.id)
      continue
    }
    try {
      const { data } = await createVulnTag({ name })
      tagOptions.value = [...tagOptions.value, data]
      next.push(data.id)
    } catch (e) {
      ElMessage.error((e as Error).message)
    }
  }
  form.tagIds = [...new Set(next)]
}

async function save() {
  if (!props.vulnId) return
  await formRef.value?.validate()
  saving.value = true
  try {
    const body: VulnUpdatePayload & { tagIds?: number[] } = {
      title: form.title,
      severityLevel: form.severityLevel,
      vendorVulnId: form.vendorVulnId || undefined,
      cveId: form.cveId || undefined,
      vulnType: form.vulnType || undefined,
      location: form.location || undefined,
      cweId: form.cweId || undefined,
      cvssScore: form.cvssScore,
      cvssVector: form.cvssVector || undefined,
      affectedComponent: showScaFields.value
        ? form.componentName || form.affectedComponent || undefined
        : form.affectedComponent || undefined,
      protocol: form.protocol || undefined,
      requestMethod: form.requestMethod || undefined,
      port: form.port,
      description: form.description || undefined,
      impact: form.impact || undefined,
      remediation: form.remediation || undefined,
      evidence: form.evidence || undefined,
      referencesText: form.referencesText || undefined,
      projectAssetId: form.projectAssetId,
      appSystemId: form.appSystemId,
      appSubsystemId: form.appSubsystemId,
    }
    if (showScaFields.value) {
      body.componentName = form.componentName || undefined
      body.affectedVersionRange = form.affectedVersionRange || undefined
      body.fixedVersion = form.fixedVersion || undefined
      body.cpe = form.cpe || undefined
      body.dependencyScope = form.dependencyScope || undefined
      body.ghsaId = form.ghsaId || undefined
      body.osvId = form.osvId || undefined
      body.publishedAt = form.publishedAt || undefined
      body.vulnIntelStatus = form.vulnIntelStatus || undefined
      body.attackVector = form.attackVector || undefined
    }
    body.customFields = extraFields.value
    body.tagIds = form.tagIds
    const { data } = await updateVulnerability(props.vulnId, body)
    ElMessage.success('已保存')
    emit('saved', data)
    emit('update:visible', false)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

watch(
  () => props.visible,
  (v) => {
    if (v) openLoad()
  },
)
</script>

<style scoped>
.tag-dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  margin-right: 6px;
  border-radius: 50%;
}
.picked-tag {
  display: inline-flex;
  align-items: center;
  height: 22px;
  margin: 2px 4px 2px 0;
  padding: 0 8px;
  border: 1px solid transparent;
  border-radius: 4px;
  font-size: 12px;
  font-style: normal;
  line-height: 1;
}
.picked-x {
  margin-left: 4px;
  cursor: pointer;
  font-style: normal;
}
.tag-select :deep(.el-select__selection .el-tag) {
  display: none;
}
.form-section-title {
  margin: 4px 0 12px;
  padding-top: 8px;
  border-top: 1px solid var(--el-border-color-lighter);
  font-size: 13px;
  font-weight: 600;
  color: var(--el-text-color-secondary);
}
.drawer-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>

<style>
/* drawer body scroll for long vuln forms */
.vuln-edit-drawer.el-drawer .el-drawer__body {
  padding-bottom: 8px;
  overflow-y: auto;
}
</style>
