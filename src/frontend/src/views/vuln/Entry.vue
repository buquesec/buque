<template>
  <div class="page">
    <div class="toolbar">
      <h2 class="page-title" style="margin:0">录入漏洞</h2>
      <el-button @click="$router.push('/vulnerabilities')">返回列表</el-button>
    </div>
    <el-card shadow="never" style="max-width: 720px">
      <el-form ref="formRef" :model="form" :rules="rules" label-width="120px">
        <el-form-item label="漏洞类型">
          <el-select v-model="form.sourceTypeId" style="width: 100%" @change="onSourceTypeChange">
            <el-option v-for="s in sourceTypes" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="标题" prop="title">
          <el-input v-model="form.title" placeholder="漏洞标题" />
        </el-form-item>
        <el-form-item label="严重级别" prop="severityLevel">
          <el-select v-model="form.severityLevel" style="width: 100%">
            <el-option
              v-for="o in severityOptions"
              :key="o.value"
              :label="o.label"
              :value="o.value"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="第三方编号">
          <el-input v-model="form.vendorVulnId" />
        </el-form-item>
        <el-form-item label="CVE">
          <el-input v-model="form.cveId" />
        </el-form-item>
        <el-form-item label="类型">
          <el-input v-model="form.vulnType" />
        </el-form-item>
        <el-form-item label="位置">
          <el-input v-model="form.location" />
        </el-form-item>
        <el-form-item label="CWE">
          <el-input v-model="form.cweId" placeholder="如 CWE-89" />
        </el-form-item>
        <el-form-item label="CVSS 评分">
          <el-input-number v-model="form.cvssScore" :min="0" :max="10" :step="0.1" :precision="1" style="width: 100%" />
        </el-form-item>
        <el-form-item label="受影响组件">
          <el-input v-model="form.affectedComponent" />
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
        <el-form-item label="项目资产">
          <el-select v-model="form.projectAssetId" clearable style="width: 100%">
            <el-option v-for="p in projects" :key="p.id" :label="`${p.name} (${p.code})`" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="应用系统">
          <el-select v-model="form.appSystemId" clearable style="width: 100%" @change="onSystemChange">
            <el-option v-for="s in systems" :key="s.id" :label="`${s.name} (${s.code})`" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统模块">
          <el-select v-model="form.appSubsystemId" clearable style="width: 100%">
            <el-option
              v-for="s in filteredSubs"
              :key="s.id"
              :label="`${s.name} (${s.code})`"
              :value="s.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button @click="reset">重置</el-button>
          <el-button
            v-if="canAny('vuln.entry.save', 'vuln.list.create')"
            type="primary"
            :loading="saving"
            @click="save"
          >保存并入库</el-button>
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'
import { createVulnerability, listVulnFields, type VulnFieldDef } from '@/api/vuln'
import { listAppSubsystems, listAppSystems, listProjects, listSourceTypes, type AppSubsystem, type AppSystem, type ProjectAsset, type SourceType } from '@/api/asset'
import CatalogFieldInputs from '@/components/vuln/CatalogFieldInputs.vue'
import { usePermission } from '@/composables/usePermission'
import { SEVERITY_OPTIONS } from '@/utils/severity'

const { canAny } = usePermission()
const severityOptions = SEVERITY_OPTIONS
const router = useRouter()
const formRef = ref<FormInstance>()
const saving = ref(false)
const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const sourceTypes = ref<SourceType[]>([])
const catalogFields = ref<VulnFieldDef[]>([])
const extraFields = ref<Record<string, unknown>>({})

const form = reactive({
  title: '',
  severityLevel: 'HIGH',
  vendorVulnId: '',
  cveId: '',
  vulnType: '',
  location: '',
  cweId: '',
  cvssScore: undefined as number | undefined,
  affectedComponent: '',
  description: '',
  impact: '',
  remediation: '',
  evidence: '',
  referencesText: '',
  projectAssetId: undefined as number | undefined,
  appSystemId: undefined as number | undefined,
  appSubsystemId: undefined as number | undefined,
  sourceTypeId: undefined as number | undefined,
})

const rules: FormRules = {
  title: [{ required: true, message: '请输入标题', trigger: 'blur' }],
  severityLevel: [{ required: true, message: '请选择级别', trigger: 'change' }],
}

const filteredSubs = computed(() => {
  if (!form.appSystemId) return subsystems.value
  return subsystems.value.filter((s) => s.appSystemId === form.appSystemId)
})

function onSystemChange() {
  form.appSubsystemId = undefined
}

function currentSourceCode() {
  return sourceTypes.value.find((s) => s.id === form.sourceTypeId)?.code
}

async function loadCatalog() {
  const { data } = await listVulnFields(currentSourceCode())
  catalogFields.value = data || []
}

function onSourceTypeChange() {
  extraFields.value = {}
  loadCatalog().catch(() => {
    catalogFields.value = []
  })
}

function reset() {
  form.title = ''
  form.severityLevel = 'HIGH'
  form.vendorVulnId = ''
  form.cveId = ''
  form.vulnType = ''
  form.location = ''
  form.cweId = ''
  form.cvssScore = undefined
  form.affectedComponent = ''
  form.description = ''
  form.impact = ''
  form.remediation = ''
  form.evidence = ''
  form.referencesText = ''
  form.projectAssetId = undefined
  form.appSystemId = undefined
  form.appSubsystemId = undefined
  extraFields.value = {}
}

async function save() {
  await formRef.value?.validate()
  saving.value = true
  try {
    const { data } = await createVulnerability({
      ...form,
      customFields: extraFields.value,
    })
    ElMessage.success('已入库')
    router.push(`/vulnerabilities/${data.id}`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  const [p, s, sub, src] = await Promise.all([
    listProjects(),
    listAppSystems(),
    listAppSubsystems(),
    listSourceTypes(),
  ])
  projects.value = p.data
  systems.value = s.data
  subsystems.value = sub.data
  sourceTypes.value = src.data || []
  form.sourceTypeId = sourceTypes.value.find((t) => t.code === 'PENTEST')?.id ?? sourceTypes.value[0]?.id
  await loadCatalog()
})
</script>

<style scoped>
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}
</style>
