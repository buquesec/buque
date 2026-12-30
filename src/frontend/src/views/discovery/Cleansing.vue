<template>
  <div class="page">
    <div class="page-topbar">
      <h1>清洗映射配置</h1>
      <el-button v-if="canEdit" type="primary" @click="openCreate">新建配置</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-row :gutter="16">
        <el-col :span="7">
          <el-table
            :data="profiles"
            stripe
            border
            highlight-current-row
            @current-change="onSelectProfile"
          >
            <el-table-column prop="name" label="名称" min-width="110" />
            <el-table-column prop="code" label="编码" width="110" />
            <el-table-column prop="ruleCount" label="规则数" width="70" />
          </el-table>
        </el-col>
        <el-col :span="17">
          <el-card v-if="current" shadow="never">
            <template #header>
              <div class="card-head">
                <span>{{ current.name }}（{{ current.code }}）</span>
                <div>
                  <el-button v-if="canEdit" size="small" :loading="saving" type="primary" @click="saveCurrent">
                    保存
                  </el-button>
                  <el-button
                    v-if="canEdit && !isBuiltin"
                    size="small"
                    type="danger"
                    plain
                    @click="removeCurrent"
                  >删除</el-button>
                </div>
              </div>
            </template>
            <el-form label-width="80px" style="margin-bottom: 12px">
              <el-form-item label="名称">
                <el-input v-model="editName" :disabled="!canEdit" />
              </el-form-item>
              <el-form-item label="说明">
                <el-input v-model="editDesc" type="textarea" :rows="2" :disabled="!canEdit" />
              </el-form-item>
            </el-form>
            <div class="rules-toolbar">
              <span>字段映射规则</span>
              <el-button v-if="canEdit" size="small" @click="addRule">添加规则</el-button>
            </div>
            <el-table :data="rules" size="small" border row-key="__key">
              <el-table-column label="源字段（工具原始）" min-width="160">
                <template #default="{ row }">
                  <el-select
                    v-model="row.sourcePath"
                    filterable
                    allow-create
                    default-first-option
                    :disabled="!canEdit"
                    style="width: 100%"
                  >
                    <el-option
                      v-for="h in sourceHints"
                      :key="h.code"
                      :label="`${h.label}（${h.code}）`"
                      :value="h.code"
                    >
                      <div class="opt-main">{{ h.label }} <code>{{ h.code }}</code></div>
                      <div v-if="h.hint" class="opt-hint">{{ h.hint }}</div>
                    </el-option>
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="目标字段（平台）" min-width="160">
                <template #default="{ row }">
                  <el-select v-model="row.targetField" :disabled="!canEdit" style="width: 100%">
                    <el-option
                      v-for="t in targetFields"
                      :key="t.code"
                      :label="`${t.group ? t.group + ' · ' : ''}${t.label}（${t.code}）`"
                      :value="t.code"
                    >
                      <div class="opt-main">{{ t.group ? t.group + ' · ' : '' }}{{ t.label }} <code>{{ t.code }}</code></div>
                      <div v-if="t.hint" class="opt-hint">{{ t.hint }}</div>
                    </el-option>
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="转换方式" width="160">
                <template #default="{ row }">
                  <el-select
                    v-model="row.transform"
                    clearable
                    :disabled="!canEdit"
                    style="width: 100%"
                    @change="() => onTransformChange(row)"
                  >
                    <el-option
                      v-for="t in transforms"
                      :key="t.code || 'none'"
                      :label="t.label"
                      :value="t.code"
                    >
                      <div class="opt-main">{{ t.label }}</div>
                      <div v-if="t.hint" class="opt-hint">{{ t.hint }}</div>
                    </el-option>
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="对照表" width="100">
                <template #default="{ row }">
                  <el-button
                    v-if="needsMap(row.transform)"
                    link
                    type="primary"
                    @click="openMapEditor(row)"
                  >编辑</el-button>
                  <span v-else class="muted">—</span>
                </template>
              </el-table-column>
              <el-table-column label="必填" width="60">
                <template #default="{ row }">
                  <el-checkbox v-model="row.requiredFlag" :disabled="!canEdit" />
                </template>
              </el-table-column>
              <el-table-column label="排序" width="90">
                <template #default="{ row }">
                  <el-input-number v-model="row.sortOrder" :min="1" :disabled="!canEdit" controls-position="right" />
                </template>
              </el-table-column>
              <el-table-column v-if="canEdit" label="" width="60">
                <template #default="{ $index }">
                  <el-button link type="danger" @click="rules.splice($index, 1)">删</el-button>
                </template>
              </el-table-column>
            </el-table>
          </el-card>
          <el-empty v-else description="请选择左侧清洗配置" />
        </el-col>
      </el-row>
    </div>

    <el-dialog v-model="createDlg" title="新建清洗配置" width="480px" destroy-on-close>
      <el-form label-width="80px">
        <el-form-item label="编码" required>
          <el-input v-model="createForm.code" placeholder="如 SONAR_CUSTOM" />
        </el-form-item>
        <el-form-item label="名称" required>
          <el-input v-model="createForm.name" />
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="createForm.description" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="createProfile">创建</el-button>
      </template>
    </el-dialog>

    <!-- 枚举/数组对照表编辑 -->
    <el-dialog
      v-model="mapDlg"
      :title="mapDialogTitle"
      width="640px"
      destroy-on-close
      @closed="mapEditing = null"
    >
      <template v-if="mapEditing">
        <el-alert type="info" :closable="false" show-icon style="margin-bottom: 12px">
          <template v-if="mapEditing.transform === 'VALUE_MAP'">
            工具枚举值 → 平台枚举值
          </template>
          <template v-else>
            对源数组每个元素做枚举映射
          </template>
        </el-alert>
        <el-form v-if="mapEditing.transform === 'ARRAY_MAP'" label-width="120px" style="margin-bottom: 8px">
          <el-form-item label="元素字段路径">
            <el-input
              v-model="mapForm.elementPath"
              :disabled="!canEdit"
              placeholder="元素为对象时取其字段，如 softwareQuality；纯字符串数组留空"
            />
          </el-form-item>
          <el-form-item label="保留未匹配">
            <el-switch v-model="mapForm.keepUnmapped" :disabled="!canEdit" />
          </el-form-item>
        </el-form>
        <el-form label-width="120px" style="margin-bottom: 8px">
          <el-form-item label="默认值">
            <el-input
              v-model="mapForm.default"
              :disabled="!canEdit"
              placeholder="找不到对照时使用（可选）"
              clearable
            />
          </el-form-item>
          <el-form-item label="忽略大小写">
            <el-switch v-model="mapForm.caseInsensitive" :disabled="!canEdit" />
          </el-form-item>
        </el-form>
        <div class="map-toolbar">
          <span>对照表（源枚举 → 平台枚举）</span>
          <el-button v-if="canEdit" size="small" @click="mapForm.pairs.push({ from: '', to: '' })">添加一行</el-button>
        </div>
        <el-table :data="mapForm.pairs" size="small" border>
          <el-table-column label="源枚举值（工具）" min-width="160">
            <template #default="{ row }">
              <el-input v-model="row.from" :disabled="!canEdit" placeholder="如 BLOCKER" />
            </template>
          </el-table-column>
          <el-table-column label="平台枚举值" min-width="160">
            <template #default="{ row }">
              <el-input v-model="row.to" :disabled="!canEdit" placeholder="如 CRITICAL" />
            </template>
          </el-table-column>
          <el-table-column v-if="canEdit" label="" width="60">
            <template #default="{ $index }">
              <el-button link type="danger" @click="mapForm.pairs.splice($index, 1)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </template>
      <template #footer>
        <el-button @click="mapDlg = false">取消</el-button>
        <el-button v-if="canEdit" type="primary" @click="applyMapEditor">确定</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  createCleansingProfile,
  deleteCleansingProfile,
  getCleansingProfile,
  getCleansingMeta,
  listCleansingProfiles,
  updateCleansingProfile,
  type CleansingProfile,
  type FieldMeta,
  type MappingRuleRow,
  type TransformConfig,
  type TransformMeta,
} from '@/api/discovery'
import { usePermission } from '@/composables/usePermission'

type RuleRow = MappingRuleRow & { __key?: string }

const { can } = usePermission()
const canEdit = computed(() => can('discovery.cleansing.edit'))

const loading = ref(false)
const saving = ref(false)
const profiles = ref<CleansingProfile[]>([])
const current = ref<CleansingProfile | null>(null)
const rules = ref<RuleRow[]>([])
const editName = ref('')
const editDesc = ref('')
const targetFields = ref<FieldMeta[]>([])
const transforms = ref<TransformMeta[]>([])
const sourceHints = ref<FieldMeta[]>([])
const createDlg = ref(false)
const createForm = reactive({ code: '', name: '', description: '' })

const mapDlg = ref(false)
const mapEditing = ref<RuleRow | null>(null)
const mapForm = reactive({
  pairs: [] as { from: string; to: string }[],
  default: '' as string,
  elementPath: '' as string,
  keepUnmapped: true,
  caseInsensitive: true,
})

const mapDialogTitle = computed(() => {
  const t = mapEditing.value?.transform
  if (t === 'ARRAY_MAP') return '数组对照配置（ARRAY_MAP）'
  return '枚举对照配置（VALUE_MAP）'
})

const isBuiltin = computed(() => current.value?.code === 'SONAR_DEFAULT')

function needsMap(transform?: string | null) {
  return transform === 'VALUE_MAP' || transform === 'ARRAY_MAP'
}

function normalizeFields(raw: FieldMeta[] | string[] | undefined, fallback: FieldMeta[]): FieldMeta[] {
  if (!raw?.length) return fallback
  if (typeof raw[0] === 'string') {
    return (raw as string[]).map((code) => ({ code, label: code, hint: '' }))
  }
  return raw as FieldMeta[]
}

function ensureTransformConfig(row: RuleRow) {
  if (!row.transformConfig) {
    row.transformConfig = { map: {}, caseInsensitive: true, keepUnmapped: true }
  }
  if (!row.transformConfig.map) {
    row.transformConfig.map = {}
  }
}

function onTransformChange(row: RuleRow) {
  if (needsMap(row.transform)) {
    ensureTransformConfig(row)
    if (!Object.keys(row.transformConfig!.map || {}).length) {
      openMapEditor(row)
    }
  }
}

function openMapEditor(row: RuleRow) {
  ensureTransformConfig(row)
  const cfg = row.transformConfig!
  mapEditing.value = row
  mapForm.pairs = Object.entries(cfg.map || {}).map(([from, to]) => ({ from, to: String(to) }))
  if (!mapForm.pairs.length) {
    mapForm.pairs = [
      { from: 'BLOCKER', to: 'CRITICAL' },
      { from: 'CRITICAL', to: 'CRITICAL' },
      { from: 'MAJOR', to: 'HIGH' },
      { from: 'MINOR', to: 'MEDIUM' },
      { from: 'INFO', to: 'LOW' },
    ]
  }
  mapForm.default = cfg.default != null ? String(cfg.default) : ''
  mapForm.elementPath = cfg.elementPath || ''
  mapForm.keepUnmapped = cfg.keepUnmapped !== false
  mapForm.caseInsensitive = cfg.caseInsensitive !== false
  mapDlg.value = true
}

function applyMapEditor() {
  const row = mapEditing.value
  if (!row) return
  const map: Record<string, string> = {}
  for (const p of mapForm.pairs) {
    const from = p.from.trim()
    const to = p.to.trim()
    if (from && to) map[from] = to
  }
  if (!Object.keys(map).length) {
    ElMessage.warning('请至少配置一行有效对照（源枚举 → 平台枚举）')
    return
  }
  const cfg: TransformConfig = {
    map,
    caseInsensitive: mapForm.caseInsensitive,
  }
  if (mapForm.default.trim()) cfg.default = mapForm.default.trim()
  if (row.transform === 'ARRAY_MAP') {
    if (mapForm.elementPath.trim()) cfg.elementPath = mapForm.elementPath.trim()
    cfg.keepUnmapped = mapForm.keepUnmapped
  }
  row.transformConfig = cfg
  mapDlg.value = false
  ElMessage.success('已写入，请保存')
}

function buildRulePayload(r: RuleRow, i: number) {
  const transform = r.transform || null
  const body: Record<string, unknown> = {
    sourcePath: r.sourcePath,
    targetField: r.targetField,
    transform,
    requiredFlag: !!r.requiredFlag,
    sortOrder: r.sortOrder ?? (i + 1) * 10,
  }
  if (needsMap(transform)) {
    body.transformConfig = r.transformConfig || { map: {} }
  }
  return body
}

async function load() {
  loading.value = true
  try {
    const [a, m] = await Promise.all([listCleansingProfiles(), getCleansingMeta()])
    profiles.value = a.data
    targetFields.value = normalizeFields(m.data.targetFields, [])
    transforms.value = m.data.transforms || []
    sourceHints.value = normalizeFields(
      m.data.sourceHints,
      (m.data.sonarSourceHints || []).map((code) => ({ code, label: code })),
    )
    if (!current.value && profiles.value.length) {
      await onSelectProfile(profiles.value[0])
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function onSelectProfile(row: CleansingProfile | null) {
  if (!row) {
    current.value = null
    rules.value = []
    return
  }
  try {
    const { data } = await getCleansingProfile(row.id)
    current.value = data
    editName.value = data.name
    editDesc.value = data.description || ''
    rules.value = (data.rules || []).map((r, idx) => ({
      ...r,
      __key: `${r.id ?? 'n'}-${idx}`,
      transform: r.transform || '',
      requiredFlag: !!r.requiredFlag,
      transformConfig: r.transformConfig || undefined,
    }))
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function addRule() {
  rules.value.push({
    __key: `new-${Date.now()}`,
    sourcePath: 'message',
    targetField: 'title',
    transform: '',
    requiredFlag: false,
    sortOrder: (rules.value.length + 1) * 10,
  })
}

function openCreate() {
  createForm.code = ''
  createForm.name = ''
  createForm.description = ''
  createDlg.value = true
}

async function createProfile() {
  if (!createForm.code.trim() || !createForm.name.trim()) {
    ElMessage.warning('请填写编码与名称')
    return
  }
  saving.value = true
  try {
    const { data } = await createCleansingProfile({
      code: createForm.code.trim(),
      name: createForm.name.trim(),
      description: createForm.description || null,
      rules: [
        { sourcePath: 'key', targetField: 'externalId', requiredFlag: true, sortOrder: 10 },
        { sourcePath: 'message', targetField: 'title', requiredFlag: true, sortOrder: 20 },
        {
          sourcePath: 'severity',
          targetField: 'severityLevel',
          transform: 'VALUE_MAP',
          transformConfig: {
            map: {
              BLOCKER: 'CRITICAL',
              CRITICAL: 'CRITICAL',
              MAJOR: 'HIGH',
              HIGH: 'HIGH',
              MINOR: 'MEDIUM',
              MEDIUM: 'MEDIUM',
              INFO: 'LOW',
              LOW: 'LOW',
            },
            default: 'MEDIUM',
            caseInsensitive: true,
          },
          requiredFlag: true,
          sortOrder: 30,
        },
      ],
    })
    ElMessage.success('已创建')
    createDlg.value = false
    await load()
    await onSelectProfile(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function saveCurrent() {
  if (!current.value) return
  for (const r of rules.value) {
    if (needsMap(r.transform)) {
      const map = r.transformConfig?.map
      if (!map || !Object.keys(map).length) {
        ElMessage.warning(`规则「${r.sourcePath} → ${r.targetField}」使用枚举/数组对照，请先编辑对照表`)
        return
      }
    }
  }
  saving.value = true
  try {
    const { data } = await updateCleansingProfile(current.value.id, {
      name: editName.value.trim(),
      description: editDesc.value || null,
      rules: rules.value.map((r, i) => buildRulePayload(r, i)),
    })
    ElMessage.success('已保存')
    await load()
    await onSelectProfile(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function removeCurrent() {
  if (!current.value) return
  await ElMessageBox.confirm(`删除清洗配置 ${current.value.code}？`, '确认')
  try {
    await deleteCleansingProfile(current.value.id)
    ElMessage.success('已删除')
    current.value = null
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(load)
</script>

<style scoped>
.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.rules-toolbar,
.map-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
  font-weight: 600;
}
.hint {
  margin-top: 10px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.5;
}
.hint code,
.opt-main code {
  font-size: 12px;
  padding: 0 4px;
  background: var(--el-fill-color-light);
  border-radius: 3px;
}
.opt-main {
  line-height: 1.3;
}
.opt-hint {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.35;
  margin-top: 2px;
}
.muted {
  color: var(--el-text-color-placeholder);
}
</style>
