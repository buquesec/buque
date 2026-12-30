<template>
  <div class="page">
    <div class="page-topbar">
      <h1>漏洞信息配置</h1>
      <el-button
        v-if="showSave"
        type="primary"
        :loading="saving"
        @click="saveCurrent"
      >保存</el-button>
    </div>
    <div class="page-body" v-loading="loading">
      <el-card shadow="never" class="proto-card">
        <el-tabs v-model="activeTab">
          <el-tab-pane name="types">
            <template #label>
              <span class="tab-label">
                漏洞类型
                <el-popover placement="bottom-start" :width="440" trigger="hover">
                  <template #reference>
                    <button type="button" class="help-btn" aria-label="漏洞类型说明" @click.stop>
                      <el-icon :size="16"><QuestionFilled /></el-icon>
                    </button>
                  </template>
                  <div class="help-pop">
                    Excel「来源类型」填写类型编码或名称。扫描结果自带类型时，须与此处编码或名称一致。
                  </div>
                </el-popover>
              </span>
            </template>
            <p class="hint" style="margin-top:0">{{ importHint || '导入填写已启用类型的编码或名称；扫描按工具映射对应到平台类型。' }}</p>
            <el-table :data="typeDraft" size="small" class="type-table">
              <el-table-column label="编码" min-width="120">
                <template #default="{ row }">
                  <el-input v-model="row.code" :disabled="!canEditDedup || row.builtIn" placeholder="如 SAST" />
                </template>
              </el-table-column>
              <el-table-column label="名称" min-width="160">
                <template #default="{ row }">
                  <el-input v-model="row.name" :disabled="!canEditDedup" placeholder="如 Web扫描" />
                </template>
              </el-table-column>
              <el-table-column label="排序" width="88">
                <template #default="{ row }">
                  <el-input-number v-model="row.sortOrder" :disabled="!canEditDedup" :min="0" :max="9999" controls-position="right" style="width: 76px" />
                </template>
              </el-table-column>
              <el-table-column label="启用" width="80">
                <template #default="{ row }">
                  <el-switch v-model="row.enabled" :disabled="!canEditDedup" />
                </template>
              </el-table-column>
              <el-table-column v-if="canEditDedup" label="" width="56">
                <template #default="{ row, $index }">
                  <el-button
                    v-if="!row.builtIn"
                    type="danger"
                    link
                    :disabled="(row.usedByVulns || 0) > 0 || (row.usedByTools || 0) > 0"
                    @click="typeDraft.splice($index, 1)"
                  >删</el-button>
                </template>
              </el-table-column>
            </el-table>
            <el-button
              v-if="canEditDedup"
              class="add-type-btn"
              @click="addType"
            >新增类型</el-button>

            <p class="section-label">扫描工具 → 平台漏洞类型</p>
            <p class="hint">任务扫描默认按工具类型落到对应平台类型。结果中若带了类型字段，须与上面配置的编码或名称一致。</p>
            <el-table :data="toolMaps" size="small" class="type-table">
              <el-table-column prop="name" label="工具类型" min-width="180" />
              <el-table-column prop="code" label="编码" width="140" />
              <el-table-column label="对应漏洞类型" min-width="200">
                <template #default="{ row }">
                  <el-select v-model="row.sourceTypeId" :disabled="!canEditDedup" clearable placeholder="未映射" style="width: 100%">
                    <el-option
                      v-for="t in mappedTypeOptions"
                      :key="t.id"
                      :label="t.name"
                      :value="t.id"
                    />
                  </el-select>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <el-tab-pane name="regulatory">
            <template #label>
              <span class="tab-label">
                监管漏洞自动关联
                <el-popover placement="bottom-start" :width="420" trigger="hover">
                  <template #reference>
                    <button type="button" class="help-btn" aria-label="监管漏洞自动关联说明" @click.stop>
                      <el-icon :size="16"><QuestionFilled /></el-icon>
                    </button>
                  </template>
                  <div class="help-pop">
                    编号须完全一致。组件与版本均启用时，须同时满足。保存后按现有台账重新匹配。
                  </div>
                </el-popover>
              </span>
            </template>
            <el-form label-width="110px" class="dedup-form">
              <el-form-item label="启用规则">
                <el-switch v-model="regMatchForm.enabled" :disabled="!canEditDedup" />
              </el-form-item>
              <el-form-item label="匹配字段" required>
                <div class="col-draft-list" :class="{ readonly: !canEditDedup }">
                  <div
                    v-for="(item, i) in regMatchDraft"
                    :key="item.key"
                    class="col-draft-row"
                    :class="{
                      'is-dragging': colDragFrom === i,
                      'is-hidden-col': !item.visible,
                      'drop-before': colDropAt === i && colDropSide === 'before',
                      'drop-after': colDropAt === i && colDropSide === 'after',
                    }"
                    :draggable="canEditDedup"
                    @dragstart="onColDragStart(i, $event)"
                    @dragover.prevent="onColDragOver(i, $event)"
                    @drop.prevent="onColDrop"
                    @dragend="onColDragEnd"
                  >
                    <span class="col-drag-handle" title="拖动排序">
                      <el-icon :size="16"><Rank /></el-icon>
                    </span>
                    <span class="col-draft-label">{{ item.label }}</span>
                    <div class="col-vis" @mousedown.stop @click.stop>
                      <el-switch
                        v-model="item.visible"
                        :disabled="!canEditDedup"
                        inline-prompt
                        active-text="启用"
                        inactive-text="停用"
                      />
                    </div>
                  </div>
                </div>
              </el-form-item>
            </el-form>
          </el-tab-pane>

          <el-tab-pane name="dedup">
            <template #label>
              <span class="tab-label">
                漏洞防重复
                <el-popover placement="bottom-start" :width="420" trigger="hover">
                  <template #reference>
                    <button type="button" class="help-btn" aria-label="漏洞防重复说明" @click.stop>
                      <el-icon :size="16"><QuestionFilled /></el-icon>
                    </button>
                  </template>
                  <div class="help-pop">
                    同一系统模块、同一版本下，所选字段均相同则视为同一条。已关闭漏洞再次扫描到时，恢复为未处置。
                  </div>
                </el-popover>
              </span>
            </template>
            <el-form label-width="110px" class="dedup-form">
              <el-form-item label="启用规则">
                <el-switch v-model="dedupForm.enabled" :disabled="!canEditDedup" />
              </el-form-item>
              <el-form-item label="匹配字段" required>
                <el-checkbox-group v-model="dedupForm.matchFields" :disabled="!canEditDedup">
                  <el-checkbox
                    v-for="opt in sharedFieldOptions"
                    :key="opt.code"
                    :value="opt.code"
                  >{{ opt.label }}</el-checkbox>
                </el-checkbox-group>
              </el-form-item>
            </el-form>
          </el-tab-pane>

          <el-tab-pane name="autoClose">
            <template #label>
              <span class="tab-label">
                自动关闭
                <el-popover placement="bottom-start" :width="420" trigger="hover">
                  <template #reference>
                    <button type="button" class="help-btn" aria-label="自动关闭说明" @click.stop>
                      <el-icon :size="16"><QuestionFilled /></el-icon>
                    </button>
                  </template>
                  <div class="help-pop">
                    本次未再出现的漏洞，按所选字段自动关闭。仓库或分支变更的不关闭。再次扫描到时重新打开。
                  </div>
                </el-popover>
              </span>
            </template>
            <el-form label-width="110px" class="dedup-form">
              <el-form-item label="启用规则">
                <el-switch v-model="autoCloseForm.enabled" :disabled="!canEditDedup" />
              </el-form-item>
              <el-form-item label="匹配字段" required>
                <el-checkbox-group v-model="autoCloseForm.matchFields" :disabled="!canEditDedup">
                  <el-checkbox
                    v-for="opt in sharedFieldOptions"
                    :key="opt.code"
                    :value="opt.code"
                  >{{ opt.label }}</el-checkbox>
                </el-checkbox-group>
              </el-form-item>
            </el-form>
          </el-tab-pane>

          <el-tab-pane name="vpt">
            <template #label>
              <span class="tab-label">
                处置优先级
                <el-popover placement="bottom-start" :width="440" trigger="hover">
                  <template #reference>
                    <button type="button" class="help-btn" aria-label="处置优先级说明" @click.stop>
                      <el-icon :size="16"><QuestionFilled /></el-icon>
                    </button>
                  </template>
                  <div class="help-pop">
                    每个领域仅取最高一档。超过上限时按上限计算。保存后全量重算。
                  </div>
                </el-popover>
              </span>
            </template>
            <section class="vpt-card">
              <div class="vpt-card-head">
                <span>计算计划</span>
                <span class="vpt-note">到点后更新清单并全量重算。手动计算不受限制。</span>
              </div>
              <div class="vpt-schedule">
                <span class="vpt-inline-label">启用</span>
                <el-switch v-model="vptForm.scheduleEnabled" :disabled="!canEditDedup" />
                <span class="vpt-inline-label">周期</span>
                <el-select v-model="vptForm.scheduleCycle" :disabled="!canEditDedup" style="width: 108px">
                  <el-option label="每天" value="DAILY" />
                  <el-option label="每周" value="WEEKLY" />
                </el-select>
                <template v-if="vptForm.scheduleCycle === 'WEEKLY'">
                  <span class="vpt-inline-label">星期</span>
                  <el-select v-model="vptForm.scheduleWeekday" :disabled="!canEditDedup" style="width: 108px">
                    <el-option v-for="day in weekdays" :key="day.value" :label="day.label" :value="day.value" />
                  </el-select>
                </template>
                <span class="vpt-inline-label">时间</span>
                <el-time-picker
                  v-model="scheduleClock"
                  :disabled="!canEditDedup"
                  format="HH:mm"
                  value-format="HH:mm"
                  placeholder="选择时间"
                  style="width: 128px"
                />
              </div>
            </section>
            <div class="vpt-capsules">
              <div v-for="item in domainWeights" :key="item.name" class="vpt-capsule">
                <span class="vpt-capsule-name">{{ item.name }}</span>
                <span class="vpt-capsule-score">{{ item.points }}</span>
              </div>
              <div class="vpt-capsule vpt-capsule-sum" :class="{ 'is-over': weightSum > vptForm.scoreCap }">
                <span class="vpt-capsule-name">合计 / 上限</span>
                <span class="vpt-capsule-score">{{ weightSum }}<span class="vpt-capsule-cap">/ {{ vptForm.scoreCap }}</span></span>
              </div>
            </div>
            <p class="vpt-note vpt-note-block">每个领域只取一档。合计超过上限时，计算仍按总分上限封顶。</p>
            <section v-for="group in vptGroups" :key="group.title" class="vpt-card">
              <div class="vpt-card-head">
                <span>{{ group.title }}</span>
                <span class="vpt-note">{{ group.desc }}</span>
              </div>
              <div class="vpt-fields">
                <label v-for="field in group.fields" :key="field.key" class="vpt-field">
                  <span>{{ field.label }}</span>
                  <el-input-number
                    v-model="vptForm[field.key]"
                    :disabled="!canEditDedup"
                    :min="field.min"
                    :max="field.max"
                    size="small"
                    controls-position="right"
                  />
                </label>
              </div>
            </section>
            <section class="vpt-card">
              <div class="vpt-card-head">
                <span>等级线</span>
                <span class="vpt-note">达到分数线即定级。在野利用命中不低于 P1，外网则为 P0。</span>
              </div>
              <div class="vpt-fields">
                <label v-for="field in levelLineFields" :key="field.key" class="vpt-field">
                  <span>{{ field.label }}</span>
                  <el-input-number
                    v-model="vptForm[field.key]"
                    :disabled="!canEditDedup"
                    :min="field.min"
                    :max="field.max"
                    size="small"
                    controls-position="right"
                  />
                </label>
              </div>
              <div class="vpt-card-head vpt-subhead">
                <span>白名单临期</span>
                <span class="vpt-note">窗口内加分并回到待办。到期后加分消失。天数填 0 则不提前处理。</span>
              </div>
              <div class="vpt-fields">
                <label v-for="field in whitelistSoonFields" :key="field.key" class="vpt-field">
                  <span>{{ field.label }}</span>
                  <el-input-number
                    v-model="vptForm[field.key]"
                    :disabled="!canEditDedup"
                    :min="field.min"
                    :max="field.max"
                    size="small"
                    controls-position="right"
                  />
                </label>
              </div>
            </section>
            <section class="vpt-card">
              <div class="vpt-card-head">
                <span>处置时限</span>
                <span class="vpt-note">从第一次定级当天起算。未计算不计时限。等级变化后仍从第一次定级起算。</span>
              </div>
              <div class="vpt-schedule">
                <span class="vpt-inline-label">到期自动推进待办</span>
                <el-switch v-model="vptForm.slaPushEnabled" :disabled="!canEditDedup" />
                <span class="vpt-note">同一模块同时到期的合并成一张工单。已有进行中工单的不再另开。</span>
              </div>
              <div class="vpt-fields">
                <label v-for="field in slaDayFields" :key="field.key" class="vpt-field">
                  <span>{{ field.label }}</span>
                  <el-input-number
                    v-model="vptForm[field.key]"
                    :disabled="!canEditDedup"
                    :min="field.min"
                    :max="field.max"
                    size="small"
                    controls-position="right"
                  />
                </label>
              </div>
            </section>
            <section class="vpt-card">
              <div class="vpt-card-head">
                <span>外部数据</span>
                <span class="vpt-note">填网址或上传文件。服务器不能上网时用上传。</span>
              </div>
              <div class="vpt-feed">
                <span class="vpt-feed-name">EPSS</span>
                <el-input v-model="vptForm.epssUrl" :disabled="!canEditDedup" placeholder="https:// 开头的 CSV 或 .gz" />
                <el-button :disabled="!canEditDedup" :loading="epssFetching" @click="importEpssByUrl">从网址导入</el-button>
                <el-button :disabled="!canEditDedup" @click="epssFileRef?.click()">上传文件</el-button>
                <span class="vpt-note">{{ epssStatus }}</span>
              </div>
              <input ref="epssFileRef" class="vpt-file" type="file" accept=".csv,.gz,.txt" @change="onEpssFile" />
              <div class="vpt-feed">
                <span class="vpt-feed-name">在野利用</span>
                <el-input v-model="vptForm.kevUrl" :disabled="!canEditDedup" placeholder="https:// 开头的 JSON 或 CSV" />
                <el-button :disabled="!canEditDedup" :loading="kevFetching" @click="importKevByUrl">从网址导入</el-button>
                <el-button :disabled="!canEditDedup" @click="kevFileRef?.click()">上传文件</el-button>
                <span class="vpt-note">{{ kevStatus }}</span>
              </div>
              <input ref="kevFileRef" class="vpt-file" type="file" accept=".json,.csv,.gz" @change="onKevFile" />
            </section>
          </el-tab-pane>
          <el-tab-pane label="统计刷新" name="stats">
            <el-form label-width="120px" class="dedup-form">
              <el-form-item label="态势整包">
                <el-input v-model="statsForm.postureCron" :disabled="!canStats" placeholder="0 8/15 * * * *" />
              </el-form-item>
              <el-form-item label="列表全库条数">
                <el-input v-model="statsForm.listCountCron" :disabled="!canStats" placeholder="0 1/5 * * * *" />
              </el-form-item>
              <p class="hint">6 段：秒 分 时 日 月 周。秒填 0。两次至少隔 1 分钟。保存后下一轮按新的跑，不用重启。</p>
              <p class="hint">态势最近一次 {{ statsForm.postureLast || '还没有' }} {{ statsForm.postureLastCron }}</p>
              <p class="hint">列表条数最近一次 {{ statsForm.listLast || '还没有' }} {{ statsForm.listLastCron }}</p>
              <p v-if="statsForm.postureError" class="hint">态势：{{ statsForm.postureError }}</p>
              <p v-if="statsForm.listError" class="hint">列表条数：{{ statsForm.listError }}</p>
            </el-form>
          </el-tab-pane>
        </el-tabs>
        <p v-if="activeTab === 'stats' ? !canStats : !canEditDedup" class="hint">当前账号无修改权限，仅可查看。</p>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { QuestionFilled, Rank } from '@element-plus/icons-vue'
import {
  getPrimaryDedupRule,
  updatePrimaryDedupRule,
  getAutoCloseRule,
  updateAutoCloseRule,
  getRegulatoryMatchRule,
  updateRegulatoryMatchRule,
  getSourceTypeCatalog,
  saveSourceTypeCatalog,
  getVptModel,
  updateVptModel,
  getStatsRefresh,
  updateStatsRefresh,
  type DedupFieldOption,
  type PlatformVulnType,
  type ToolTypeMap,
  type VptModelConfig,
} from '@/api/system'
import { uploadEpss, uploadKev, importEpssUrl, importKevUrl } from '@/api/vuln'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'

const { can } = usePermission()

const DEFAULT_REG_FIELDS: DedupFieldOption[] = [
  { code: 'cve_id', label: 'CVE' },
  { code: 'vendor_vuln_id', label: '厂商编号' },
  { code: 'cnvd_id', label: 'CNVD' },
  { code: 'cnnvd_id', label: 'CNNVD' },
]
const ALL_REG_FIELDS: DedupFieldOption[] = [
  ...DEFAULT_REG_FIELDS,
  { code: 'affected_component', label: '影响组件' },
  { code: 'affected_version_range', label: '版本范围' },
]

type MatchDraft = { key: string; label: string; visible: boolean }
type ConfigTab = 'types' | 'regulatory' | 'dedup' | 'autoClose' | 'vpt' | 'stats'
type VptNumberKey = {
  [K in keyof VptModelConfig]-?: NonNullable<VptModelConfig[K]> extends number ? K : never
}[keyof VptModelConfig]
type VptField = { key: VptNumberKey; label: string; min: number; max: number }

const levelLineFields: VptField[] = [
  { key: 'scoreCap', label: '总分上限', min: 1, max: 100 },
  { key: 'levelP0', label: 'P0', min: 1, max: 100 },
  { key: 'levelP1', label: 'P1', min: 1, max: 100 },
  { key: 'levelP2', label: 'P2', min: 1, max: 100 },
  { key: 'kevFloorScore', label: '在野利用最低分', min: 0, max: 100 },
  { key: 'kevExposedFloorScore', label: '在野且外网最低分', min: 0, max: 100 },
]
const whitelistSoonFields: VptField[] = [
  { key: 'whitelistSoonDays', label: '窗口天数', min: 0, max: 90 },
  { key: 'whitelistSoonPoints', label: '临期加分', min: 0, max: 100 },
]
const slaDayFields: VptField[] = [
  { key: 'slaP0Days', label: 'P0 天数', min: 1, max: 365 },
  { key: 'slaP1Days', label: 'P1 天数', min: 1, max: 365 },
  { key: 'slaP2Days', label: 'P2 天数', min: 1, max: 365 },
  { key: 'slaP3Days', label: 'P3 天数', min: 1, max: 365 },
]

const activeTab = ref<ConfigTab>('types')
const loading = ref(false)
const saving = ref(false)
const typeDraft = ref<PlatformVulnType[]>([])
const toolMaps = ref<ToolTypeMap[]>([])
const importHint = ref('')
const mappedTypeOptions = computed(() => typeDraft.value.filter((x) => x.id != null))
const dedupForm = reactive({
  enabled: true,
  matchFields: ['vendor_vuln_id'] as string[],
})
const autoCloseForm = reactive({
  enabled: false,
  matchFields: ['external_id'] as string[],
})
const regMatchForm = reactive({
  enabled: true,
  matchFields: DEFAULT_REG_FIELDS.map((o) => o.code),
})
const regMatchOptions = ref<DedupFieldOption[]>([...ALL_REG_FIELDS])
const regMatchDraft = ref<MatchDraft[]>(buildRegDraft(regMatchForm.matchFields, regMatchOptions.value))
const vptForm = reactive<VptModelConfig>({
  cvssMultiplier: 5,
  cvssCap: 50,
  severityCritical: 50,
  severityHigh: 38,
  severityMedium: 25,
  severityLow: 12,
  exposurePublic: 20,
  exposureInternal: 8,
  certLevel4: 15,
  certLevel3: 12,
  certLevel2: 9,
  certLevel1: 6,
  certOther: 3,
  regulatoryHit: 10,
  epssMultiplier: 15,
  epssCap: 15,
  scoreCap: 100,
  levelP0: 85,
  levelP1: 65,
  levelP2: 40,
  kevFloorScore: 65,
  kevExposedFloorScore: 85,
  whitelistSoonDays: 7,
  whitelistSoonPoints: 15,
  slaPushEnabled: false,
  slaP0Days: 7,
  slaP1Days: 15,
  slaP2Days: 30,
  slaP3Days: 90,
  scheduleEnabled: true,
  scheduleCycle: 'DAILY',
  scheduleHour: 2,
  scheduleMinute: 40,
  scheduleWeekday: 1,
  epssUrl: 'https://epss.cyentia.com/epss_scores-current.csv.gz',
  kevUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
})
const weekdays = [
  { value: 1, label: '周一' },
  { value: 2, label: '周二' },
  { value: 3, label: '周三' },
  { value: 4, label: '周四' },
  { value: 5, label: '周五' },
  { value: 6, label: '周六' },
  { value: 7, label: '周日' },
]
const scheduleClock = computed({
  get() {
    const hour = String(vptForm.scheduleHour ?? 0).padStart(2, '0')
    const minute = String(vptForm.scheduleMinute ?? 0).padStart(2, '0')
    return `${hour}:${minute}`
  },
  set(value: string) {
    const [hour, minute] = (value || '00:00').split(':')
    vptForm.scheduleHour = Number(hour)
    vptForm.scheduleMinute = Number(minute)
  },
})
const epssFetching = ref(false)
const kevFetching = ref(false)
const epssFileRef = ref<HTMLInputElement | null>(null)
const kevFileRef = ref<HTMLInputElement | null>(null)
const epssStatus = computed(() => {
  if (!vptForm.epssImportedAt) return '尚未导入'
  return `最近 ${formatDateTime(vptForm.epssImportedAt)}，更新 ${vptForm.epssUpdatedCount ?? 0} 条`
})
const kevStatus = computed(() => {
  if (!vptForm.kevImportedAt) return '尚未导入'
  return `最近 ${formatDateTime(vptForm.kevImportedAt)}，共 ${vptForm.kevCount ?? 0} 条`
})
const vptGroups = computed(() => [
  {
    title: '漏洞本身',
    weight: vptForm.cvssCap,
    desc: '有 CVSS 时按分数乘倍数，不超过上限。没有 CVSS 时用严重级别。',
    fields: [
      { key: 'cvssCap', label: '上限', min: 0, max: 100 },
      { key: 'cvssMultiplier', label: 'CVSS 倍数', min: 0, max: 100 },
      { key: 'severityCritical', label: '严重', min: 0, max: 100 },
      { key: 'severityHigh', label: '高危', min: 0, max: 100 },
      { key: 'severityMedium', label: '中危', min: 0, max: 100 },
      { key: 'severityLow', label: '低危', min: 0, max: 100 },
    ] as VptField[],
  },
  {
    title: '暴露面',
    weight: Math.max(vptForm.exposurePublic, vptForm.exposureInternal),
    desc: '只取外网或内网一档。模块填了互联网暴露就用模块，否则用所属系统。',
    fields: [
      { key: 'exposurePublic', label: '外网', min: 0, max: 100 },
      { key: 'exposureInternal', label: '内网', min: 0, max: 100 },
    ] as VptField[],
  },
  {
    title: '等保级别',
    weight: Math.max(vptForm.certLevel4, vptForm.certLevel3, vptForm.certLevel2, vptForm.certLevel1, vptForm.certOther),
    desc: '按所属应用系统的等保级别取一档。',
    fields: [
      { key: 'certLevel4', label: '四级', min: 0, max: 100 },
      { key: 'certLevel3', label: '三级', min: 0, max: 100 },
      { key: 'certLevel2', label: '二级', min: 0, max: 100 },
      { key: 'certLevel1', label: '一级', min: 0, max: 100 },
      { key: 'certOther', label: '未定级', min: 0, max: 100 },
    ] as VptField[],
  },
  {
    title: '监管',
    weight: vptForm.regulatoryHit,
    desc: '命中监管漏洞时加上这一档。',
    fields: [
      { key: 'regulatoryHit', label: '命中', min: 0, max: 100 },
    ] as VptField[],
  },
  {
    title: '利用概率',
    weight: vptForm.epssCap,
    desc: 'EPSS 乘倍数后不超过上限。没有 EPSS 时这一档为 0。',
    fields: [
      { key: 'epssCap', label: '上限', min: 0, max: 100 },
      { key: 'epssMultiplier', label: '倍数', min: 0, max: 100 },
    ] as VptField[],
  },
])
const domainWeights = computed(() => vptGroups.value.map((group) => ({ name: group.title, points: group.weight })))
const weightSum = computed(() => domainWeights.value.reduce((sum, item) => sum + (Number(item.points) || 0), 0))
const colDragFrom = ref<number | null>(null)
const colDropAt = ref<number | null>(null)
const colDropSide = ref<'before' | 'after' | null>(null)
const sharedFieldOptions = ref<DedupFieldOption[]>([
  { code: 'tool_instance_id', label: '同一工具实例' },
  { code: 'external_id', label: '外部ID' },
  { code: 'vendor_vuln_id', label: '第三方漏洞编号' },
  { code: 'cve_id', label: 'CVE' },
  { code: 'title', label: '标题' },
  { code: 'fingerprint', label: '指纹' },
  { code: 'repo_branch', label: '代码分支' },
])

const canEditDedup = computed(() => can('system.vuln-config.dedupRule'))
const canStats = computed(() => can('system.vuln-config.statsRefresh'))
const showSave = computed(() => (activeTab.value === 'stats' ? canStats.value : canEditDedup.value))
const statsForm = reactive({
  postureCron: '',
  listCountCron: '',
  postureLast: '',
  postureLastCron: '',
  postureError: '',
  listLast: '',
  listLastCron: '',
  listError: '',
})

function buildRegDraft(saved: string[] | undefined, pool: DedupFieldOption[]): MatchDraft[] {
  const byKey = new Map(pool.map((o) => [o.code, o.label]))
  const seen = new Set<string>()
  const draft: MatchDraft[] = []
  for (const key of saved || []) {
    if (!byKey.has(key) || seen.has(key)) continue
    seen.add(key)
    draft.push({ key, label: byKey.get(key) || key, visible: true })
  }
  for (const opt of pool) {
    if (seen.has(opt.code)) continue
    draft.push({ key: opt.code, label: opt.label, visible: false })
  }
  return draft
}

function keysFromDraft(draft: MatchDraft[]) {
  return draft.filter((d) => d.visible).map((d) => d.key)
}

function onColDragStart(index: number, e: DragEvent) {
  if (!canEditDedup.value) {
    e.preventDefault()
    return
  }
  colDragFrom.value = index
  colDropAt.value = null
  colDropSide.value = null
  e.dataTransfer?.setData('text/plain', regMatchDraft.value[index]?.key || String(index))
  if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move'
}

function onColDragOver(index: number, e: DragEvent) {
  if (colDragFrom.value == null) return
  if (e.dataTransfer) e.dataTransfer.dropEffect = 'move'
  const row = e.currentTarget as HTMLElement
  const rect = row.getBoundingClientRect()
  const side: 'before' | 'after' = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after'
  let to = index + (side === 'after' ? 1 : 0)
  const from = colDragFrom.value
  if (from < to) to -= 1
  if (from === to) {
    colDropAt.value = null
    colDropSide.value = null
    return
  }
  colDropAt.value = index
  colDropSide.value = side
}

function clearColDrag() {
  colDragFrom.value = null
  colDropAt.value = null
  colDropSide.value = null
}

function onColDrop() {
  const from = colDragFrom.value
  const over = colDropAt.value
  const side = colDropSide.value
  if (from == null || over == null || !side) {
    clearColDrag()
    return
  }
  let to = over + (side === 'after' ? 1 : 0)
  if (from < to) to -= 1
  if (from !== to) {
    const copy = [...regMatchDraft.value]
    const [item] = copy.splice(from, 1)
    copy.splice(to, 0, item)
    regMatchDraft.value = copy
  }
  clearColDrag()
}

function onColDragEnd() {
  clearColDrag()
}

async function load() {
  loading.value = true
  try {
    const [dedup, autoClose, regMatch, types, vpt, stats] = await Promise.all([
      getPrimaryDedupRule(),
      getAutoCloseRule(),
      getRegulatoryMatchRule(),
      getSourceTypeCatalog(),
      getVptModel(),
      getStatsRefresh().catch(() => null),
    ])
    if (stats?.data) applyStats(stats.data)
    applyTypeCatalog(types.data)
    dedupForm.enabled = !!dedup.data.enabled
    dedupForm.matchFields = [...(dedup.data.matchFields?.length ? dedup.data.matchFields : ['vendor_vuln_id'])]
    autoCloseForm.enabled = !!autoClose.data.enabled
    autoCloseForm.matchFields = [
      ...(autoClose.data.matchFields?.length ? autoClose.data.matchFields : ['external_id']),
    ]
    const opts = autoClose.data.fieldOptions?.length
      ? autoClose.data.fieldOptions
      : dedup.data.fieldOptions
    if (opts?.length) {
      sharedFieldOptions.value = opts
    }
    const pool = [...ALL_REG_FIELDS]
    if (regMatch.data.fieldOptions?.length) {
      for (const opt of regMatch.data.fieldOptions) {
        if (!pool.some((p) => p.code === opt.code)) pool.push(opt)
      }
    }
    regMatchOptions.value = pool
    regMatchForm.enabled = regMatch.data.enabled !== false
    regMatchForm.matchFields = [
      ...(regMatch.data.matchFields?.length
        ? regMatch.data.matchFields
        : DEFAULT_REG_FIELDS.map((o) => o.code)),
    ]
    regMatchDraft.value = buildRegDraft(regMatchForm.matchFields, regMatchOptions.value)
    Object.assign(vptForm, vpt.data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function applyTypeCatalog(data: { items?: PlatformVulnType[]; toolMaps?: ToolTypeMap[]; importHint?: string }) {
  typeDraft.value = (data.items || []).map((t) => ({
    ...t,
    sortOrder: t.sortOrder ?? 0,
    enabled: t.enabled !== false,
  }))
  toolMaps.value = (data.toolMaps || []).map((t) => ({ ...t }))
  importHint.value = data.importHint || ''
}

function addType() {
  const maxSort = typeDraft.value.reduce((m, t) => Math.max(m, t.sortOrder || 0), 0)
  typeDraft.value.push({
    code: '',
    name: '',
    sortOrder: maxSort + 10,
    enabled: true,
    builtIn: false,
  })
}

function typeCatalogPayload() {
  return {
    items: typeDraft.value.map((t) => ({
      id: t.id,
      code: t.code.trim(),
      name: t.name.trim(),
      sortOrder: t.sortOrder ?? 0,
      enabled: t.enabled !== false,
    })),
    toolMaps: toolMaps.value.map((t) => ({
      id: t.id,
      code: t.code,
      name: t.name,
      sourceTypeId: t.sourceTypeId ?? null,
    })),
  }
}

function applyStats(data: {
  postureCron?: string
  listCountCron?: string
  posture?: { lastSuccessAt?: string; lastSuccessCron?: string; lastError?: string }
  listCount?: { lastSuccessAt?: string; lastSuccessCron?: string; lastError?: string }
}) {
  statsForm.postureCron = data.postureCron || ''
  statsForm.listCountCron = data.listCountCron || ''
  statsForm.postureLast = data.posture?.lastSuccessAt || ''
  statsForm.postureLastCron = data.posture?.lastSuccessCron || ''
  statsForm.postureError = data.posture?.lastError || ''
  statsForm.listLast = data.listCount?.lastSuccessAt || ''
  statsForm.listLastCron = data.listCount?.lastSuccessCron || ''
  statsForm.listError = data.listCount?.lastError || ''
}

async function saveStats() {
  const { data } = await updateStatsRefresh({
    postureCron: statsForm.postureCron.trim(),
    listCountCron: statsForm.listCountCron.trim(),
  })
  applyStats(data)
  ElMessage.success('已保存')
}

async function saveCurrent() {
  saving.value = true
  try {
    if (activeTab.value === 'stats') {
      await saveStats()
    } else if (activeTab.value === 'types') {
      await saveTypes()
    } else if (activeTab.value === 'regulatory') {
      await saveRegulatory()
    } else if (activeTab.value === 'dedup') {
      await saveDedup()
    } else if (activeTab.value === 'vpt') {
      await saveVpt()
    } else {
      await saveAutoClose()
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function saveTypes() {
  if (!typeDraft.value.length) {
    ElMessage.warning('至少保留一种漏洞类型')
    return
  }
  if (typeDraft.value.some((t) => !t.code?.trim() || !t.name?.trim())) {
    ElMessage.warning('请填写漏洞类型的编码和名称')
    return
  }
  if (!typeDraft.value.some((t) => t.enabled !== false)) {
    ElMessage.warning('至少启用一种漏洞类型')
    return
  }
  const saved = await saveSourceTypeCatalog(typeCatalogPayload())
  applyTypeCatalog(saved.data)
  ElMessage.success('已保存')
}

async function saveVpt() {
  const saved = await updateVptModel({ ...vptForm })
  Object.assign(vptForm, saved.data)
  ElMessage.success(saved.data.message || '已保存')
}

async function importEpssByUrl() {
  epssFetching.value = true
  try {
    const { data } = await importEpssUrl(vptForm.epssUrl || '')
    ElMessage.success(data.message || `已更新 ${data.updated} 条 EPSS`)
    const fresh = await getVptModel()
    Object.assign(vptForm, fresh.data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    epssFetching.value = false
  }
}

async function importKevByUrl() {
  kevFetching.value = true
  try {
    const { data } = await importKevUrl(vptForm.kevUrl || '')
    ElMessage.success(data.message || `已导入 ${data.updated} 条在野利用记录`)
    const fresh = await getVptModel()
    Object.assign(vptForm, fresh.data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    kevFetching.value = false
  }
}

async function onEpssFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    const { data } = await uploadEpss(file)
    ElMessage.success(data.message || `已更新 ${data.updated} 条 EPSS`)
    const fresh = await getVptModel()
    Object.assign(vptForm, fresh.data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function onKevFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    const { data } = await uploadKev(file)
    ElMessage.success(data.message || `已导入 ${data.updated} 条在野利用记录`)
    const fresh = await getVptModel()
    Object.assign(vptForm, fresh.data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function saveDedup() {
  if (!dedupForm.matchFields.length) {
    ElMessage.warning('请为防重复至少选择一个匹配字段')
    return
  }
  const dedup = await updatePrimaryDedupRule({
    enabled: dedupForm.enabled,
    matchFields: [...dedupForm.matchFields],
  })
  dedupForm.enabled = !!dedup.data.enabled
  dedupForm.matchFields = [...(dedup.data.matchFields || [])]
  ElMessage.success('已保存')
}

async function saveAutoClose() {
  if (!autoCloseForm.matchFields.length) {
    ElMessage.warning('请为自动关闭至少选择一个匹配字段')
    return
  }
  const autoClose = await updateAutoCloseRule({
    enabled: autoCloseForm.enabled,
    matchFields: [...autoCloseForm.matchFields],
  })
  autoCloseForm.enabled = !!autoClose.data.enabled
  autoCloseForm.matchFields = [...(autoClose.data.matchFields || [])]
  ElMessage.success('已保存')
}

async function saveRegulatory() {
  const regFields = keysFromDraft(regMatchDraft.value)
  if (!regFields.length) {
    ElMessage.warning('请为监管漏洞自动关联至少启用一个匹配字段')
    return
  }
  const regMatch = await updateRegulatoryMatchRule({
    enabled: regMatchForm.enabled,
    matchFields: regFields,
  })
  regMatchForm.enabled = regMatch.data.enabled !== false
  regMatchForm.matchFields = [...(regMatch.data.matchFields || [])]
  regMatchDraft.value = buildRegDraft(regMatchForm.matchFields, regMatchOptions.value)
  const rematch = regMatch.data.rematch
  if (rematch) {
    ElMessage.success(`已保存，并按新规则重匹配（新增 ${rematch.added ?? 0}，移除 ${rematch.removed ?? 0}）`)
  } else {
    ElMessage.success('已保存')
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
:deep(.el-tabs__header) {
  margin-bottom: 12px;
}
.tab-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.help-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0;
  border: none;
  background: transparent;
  color: var(--el-text-color-secondary);
  cursor: help;
  line-height: 1;
}
.help-btn:hover {
  color: var(--el-color-primary);
}
.help-pop {
  font-size: 13px;
  line-height: 1.55;
  color: var(--el-text-color-regular);
}
.dedup-form {
  max-width: 860px;
}
.dedup-form :deep(.el-checkbox-group) {
  display: flex;
  flex-wrap: nowrap;
  white-space: nowrap;
  gap: 4px 16px;
}
.hint {
  margin: 12px 0 0;
  color: #6b7280;
  font-size: 13px;
  line-height: 1.5;
}
.vpt-note {
  color: var(--el-text-color-secondary);
  font-size: 12px;
  font-weight: 400;
  line-height: 1.5;
}
.vpt-note-block {
  margin: 0 0 12px;
}
.vpt-schedule {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-top: 10px;
}
.vpt-inline-label {
  color: var(--el-text-color-regular);
  font-size: 13px;
}
.vpt-capsules {
  display: flex;
  gap: 8px;
  margin-bottom: 8px;
}
.vpt-capsule {
  flex: 1;
  min-width: 0;
  padding: 8px 12px 10px;
  border: 1px solid var(--el-border-color);
  border-radius: 8px;
  background: var(--el-fill-color-blank);
}
.vpt-capsule-name {
  display: block;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.vpt-capsule-score {
  display: block;
  margin-top: 2px;
  font-size: 22px;
  font-weight: 700;
  line-height: 1.2;
}
.vpt-capsule-cap {
  margin-left: 2px;
  color: var(--el-text-color-secondary);
  font-size: 14px;
  font-weight: 500;
}
.vpt-capsule-sum.is-over {
  border-color: var(--el-color-warning);
}
.vpt-capsule-sum.is-over .vpt-capsule-score {
  color: var(--el-color-warning);
}
.vpt-fields {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  margin-top: 10px;
}
.vpt-field {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 168px;
  color: var(--el-text-color-regular);
  font-size: 13px;
}
.vpt-field :deep(.el-input-number) {
  width: 108px;
}
.vpt-subhead {
  margin-top: 14px;
}
.vpt-feed {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 10px;
}
.vpt-feed-name {
  width: 64px;
  flex: none;
  font-size: 13px;
  font-weight: 650;
}
.vpt-feed .el-input {
  flex: 1;
  min-width: 240px;
}
.vpt-file {
  display: none;
}
.vpt-card {
  margin-bottom: 12px;
  padding: 12px 16px;
  border: 1px solid var(--el-border-color);
  border-radius: 8px;
}
.vpt-card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px 16px;
  font-weight: 650;
}
.add-type-btn {
  margin: 12px 0 4px;
}
.section-label {
  margin: 20px 0 4px;
  font-weight: 600;
  font-size: 14px;
}
.type-table {
  width: 100%;
}
.col-draft-list {
  width: 100%;
  max-width: 420px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 6px;
}
.col-draft-list.readonly .col-draft-row {
  cursor: default;
}
.col-draft-row {
  position: relative;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px 8px 8px;
  border-bottom: 1px solid var(--el-border-color-extra-light);
  cursor: grab;
}
.col-draft-label {
  flex: 1;
  min-width: 0;
  font-size: 14px;
}
.col-vis {
  flex-shrink: 0;
  cursor: default;
}
.col-vis :deep(.el-switch__core) {
  min-width: 52px;
}
.col-draft-row.is-hidden-col .col-draft-label {
  color: var(--el-text-color-secondary);
}
.col-draft-row:last-child {
  border-bottom: 0;
}
.col-draft-row.is-dragging {
  opacity: 0.35;
}
.col-draft-row.drop-before::before,
.col-draft-row.drop-after::after {
  content: '';
  position: absolute;
  left: 6px;
  right: 6px;
  height: 4px;
  background: var(--el-color-primary);
  border-radius: 4px;
  z-index: 2;
  pointer-events: none;
}
.col-draft-row.drop-before::before {
  top: -2px;
}
.col-draft-row.drop-after::after {
  bottom: -2px;
}
.col-drag-handle {
  display: inline-flex;
  align-items: center;
  color: var(--el-text-color-secondary);
  flex-shrink: 0;
  padding: 2px;
}
.col-draft-row:active {
  cursor: grabbing;
}
</style>
