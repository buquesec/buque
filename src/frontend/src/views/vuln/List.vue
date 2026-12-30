<template>
  <div class="page">
    <div class="page-topbar">
      <h1>漏洞列表</h1>
      <div class="toolbar-actions">
        <el-dropdown trigger="click" @command="onToolbarCommand">
          <el-button type="primary">
            操作
            <el-icon class="el-icon--right"><ArrowDown /></el-icon>
          </el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item v-if="can('vuln.list.create')" command="entry">录入漏洞</el-dropdown-item>
              <el-dropdown-item v-if="canAny('vuln.list.import', 'vuln.list.create')" command="import">Excel 导入</el-dropdown-item>
              <el-dropdown-item v-if="canAny('vuln.list.launch', 'vuln.list.batch', 'vuln.list.create')" command="launch">批量发起处置</el-dropdown-item>
              <el-dropdown-item v-if="can('vuln.list.batch')" command="batch" :disabled="!selectedIds.length">批量处置</el-dropdown-item>
              <el-dropdown-item v-if="canAny('vuln.list.baseline', 'vuln.baseline.manage')" command="baseline" :disabled="!selectedIds.length">加入基线</el-dropdown-item>
              <el-dropdown-item v-if="canAny('vuln.list.export', 'vuln.report')" command="report">生成报告</el-dropdown-item>
              <el-dropdown-item v-if="can('vuln.list')" command="vpt">计算优先级</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </div>

    <div class="page-body">
    <el-card shadow="never" class="proto-card filter-card" style="margin-bottom: 12px">
      <QueryFilterBar
        v-model:keyword="keyword"
        v-model:conditions="conditions"
        :fields="filterFields"
        keyword-placeholder="标题 / 漏洞编号 / 第三方编号 / CVE"
        @search="search"
        @reset="resetFilters"
      />
    </el-card>

    <el-card shadow="never" class="proto-card">
      <div v-if="selectedIds.length" class="selection-bar">已选 {{ selectedIds.length }} 条</div>
      <el-table :data="rows" v-loading="loading" stripe :empty-text="pageMessage || '暂无数据'" @selection-change="onSelect">
        <el-table-column type="selection" width="48" />
        <el-table-column
          v-for="col in visibleCols"
          :key="col.key"
          :label="col.label"
          :width="col.width"
          :min-width="col.minWidth"
          :show-overflow-tooltip="!!col.tooltip"
        >
          <template #default="{ row }">
            <template v-if="col.key === 'severityLevel'">
              <el-tag :type="severityTagType(row.severityLevel)" size="small">{{ severityLabel(row.severityLevel) }}</el-tag>
            </template>
            <template v-else-if="col.key === 'vptLevel'">
              <span v-if="row.vptLevel">{{ row.vptLevel }} {{ row.vptScore }}</span>
              <span v-else>-</span>
            </template>
            <template v-else-if="col.key === 'slaDueAt'">
              <el-tag v-if="row.slaOnHold" type="warning" size="small">挂起</el-tag>
              <template v-else-if="row.slaDueOriginal && row.slaDueOriginal !== row.slaDueAt">
                <span>{{ row.slaDueOriginal }}</span>
                <el-tag type="warning" size="small" style="margin-left: 4px">顺延至 {{ row.slaDueAt }}</el-tag>
              </template>
              <el-tag v-else-if="isSlaOverdue(row)" type="danger" size="small">{{ row.slaDueAt }}</el-tag>
              <span v-else>{{ row.slaDueAt || '-' }}</span>
            </template>
            <template v-else-if="col.key === 'dispositionStatus'">
              <div class="status-cell">
                <el-tag size="small" effect="plain">{{ statusLabel(row.dispositionStatus) }}</el-tag>
                <el-tag
                  v-if="statusMarks(row)[0]"
                  size="small"
                  :type="statusMarks(row)[0].type"
                  :effect="statusMarks(row)[0].effect || 'dark'"
                >{{ statusMarks(row)[0].label }}</el-tag>
                <el-tooltip
                  v-if="statusMarks(row).length > 1"
                  placement="top"
                  :show-after="80"
                >
                  <template #content>
                    <div class="status-tip">
                      <el-tag
                        v-for="m in statusMarks(row).slice(1)"
                        :key="m.key"
                        size="small"
                        :type="m.type"
                        :effect="m.effect || 'dark'"
                      >{{ m.label }}</el-tag>
                    </div>
                  </template>
                  <el-tag size="small" type="warning" effect="plain" class="status-more">...</el-tag>
                </el-tooltip>
                <el-tag
                  v-for="t in (row.tags || []).slice(0, 2)"
                  :key="t.id"
                  size="small"
                  effect="plain"
                  class="custom-tag"
                  :style="tagChipStyle(t.color)"
                >{{ t.name }}</el-tag>
                <el-tooltip v-if="(row.tags || []).length > 2" placement="top">
                  <template #content>
                    <div class="status-tip">
                      <span v-for="t in (row.tags || []).slice(2)" :key="t.id">{{ t.name }}</span>
                    </div>
                  </template>
                  <el-tag size="small" effect="plain" class="status-more">...</el-tag>
                </el-tooltip>
              </div>
            </template>
            <template v-else-if="col.key === 'updatedAt'">{{ formatDateTime(row.updatedAt) }}</template>
            <template v-else-if="col.kind === 'catalog'">{{ customCell(row, col.fieldKey || '') }}</template>
            <template v-else-if="col.key === 'id'">{{ row.vulnNo || row.id }}</template>
            <template v-else-if="col.key === 'title'">{{ row.title }}</template>
            <template v-else-if="col.key === 'vendorVulnId'">{{ row.vendorVulnId || '-' }}</template>
            <template v-else>{{ textCell(row, col.key) }}</template>
          </template>
        </el-table-column>
        <el-table-column :width="opsColWidth" fixed="right">
          <template #header>
            <div class="ops-header">
              <span>操作</span>
              <el-tooltip content="列设置" placement="top">
                <el-button class="col-gear" text circle @click.stop="openColDlg">
                  <el-icon :size="14"><Setting /></el-icon>
                </el-button>
              </el-tooltip>
            </div>
          </template>
          <template #default="{ row }">
            <!-- 同一行动作位置固定。当前状态不能做的仍占位，灰色且不可点。 -->
            <div class="row-ops">
              <el-tooltip content="详情" placement="top" :show-after="300">
                <span class="op-slot"><el-button link type="primary" @click="goDetail(row)"><el-icon><View /></el-icon></el-button></span>
              </el-tooltip>
              <el-tooltip v-if="canEditRow" content="修改" placement="top" :show-after="300">
                <span class="op-slot"><el-button link type="primary" @click="openEdit(row)"><el-icon><EditPen /></el-icon></el-button></span>
              </el-tooltip>
              <el-tooltip v-if="canDisposition" :content="row.dispositionStatus === 'PENDING' ? '发起整改' : '当前状态不能发起整改'" placement="top" :show-after="300">
                <span class="op-slot">
                  <el-button link type="primary" :disabled="row.dispositionStatus !== 'PENDING'" @click="setStatus(row, 'IN_PROGRESS')"><el-icon><Promotion /></el-icon></el-button>
                </span>
              </el-tooltip>
              <el-tooltip v-if="canDisposition" :content="row.dispositionStatus === 'IN_PROGRESS' ? '标记已修' : '当前状态不能标记已修'" placement="top" :show-after="300">
                <span class="op-slot">
                  <el-button link type="success" :disabled="row.dispositionStatus !== 'IN_PROGRESS'" @click="setStatus(row, 'FIXED')"><el-icon><CircleCheck /></el-icon></el-button>
                </span>
              </el-tooltip>
              <el-tooltip v-if="canCloseRow" :content="canCloseStatus(row) ? '关闭' : '当前状态不能关闭'" placement="top" :show-after="300">
                <span class="op-slot">
                  <el-button link type="danger" :disabled="!canCloseStatus(row)" @click="setStatus(row, 'CLOSED', can('vuln.list.forceDisposition'))"><el-icon><CircleClose /></el-icon></el-button>
                </span>
              </el-tooltip>
              <el-tooltip v-if="can('vuln.list.delete')" content="删除" placement="top" :show-after="300">
                <span class="op-slot"><el-button link type="danger" @click="onDelete(row)"><el-icon><Delete /></el-icon></el-button></span>
              </el-tooltip>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div style="margin-top: 14px; display: flex; justify-content: flex-end">
        <div class="pager-line">
          <span v-if="!totalKnown && rows.length" class="pager-hint">总数还在计算</span>
          <el-pagination
            background
            :layout="totalKnown ? 'total, prev, pager, next, jumper' : 'prev, next'"
            :total="pagerTotal"
            :page-size="size"
            :pager-count="7"
            :current-page="page + 1"
            @current-change="onPage"
          />
        </div>
      </div>
    </el-card>
    </div>

    <el-dialog v-model="launchVisible" title="批量发起处置工单" width="780px" destroy-on-close>
      <el-form label-width="120px" v-loading="launchPreviewing">
        <el-alert
          v-if="launchError"
          type="error"
          :closable="false"
          show-icon
          :title="launchError"
          style="margin-bottom: 12px"
        />
        <el-form-item label="发起范围">
          <el-radio-group v-model="launchMode">
            <el-radio value="SELECTION">对已选 {{ selectedIds.length }} 条</el-radio>
            <el-radio value="FILTER">对当前筛选结果</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-alert
          v-if="launchMode === 'FILTER'"
          type="info"
          :closable="false"
          show-icon
          style="margin-bottom: 12px"
          title="须先选系统模块；仅未处置，最多 500 条"
        />
        <el-form-item label="工单名称" required>
          <el-input
            v-model="launchTitle"
            maxlength="120"
            show-word-limit
            placeholder="例如：转账系统模块 · SCA 处置"
            @input="launchTitleTouched = true"
          />
        </el-form-item>
        <el-form-item label="系统属性">
          <el-descriptions v-if="launchPreview" :column="2" border size="small" class="launch-sys">
            <el-descriptions-item label="应用系统">
              {{ launchPreview.appSystemName || '-' }}
              <span v-if="launchPreview.appSystemCode" class="muted">（{{ launchPreview.appSystemCode }}）</span>
            </el-descriptions-item>
            <el-descriptions-item label="系统模块">
              {{ launchPreview.appSubsystemName || '-' }}
              <span v-if="launchPreview.appSubsystemCode" class="muted">（{{ launchPreview.appSubsystemCode }}）</span>
            </el-descriptions-item>
            <el-descriptions-item label="开发部门">{{ launchPreview.devDeptName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="业主部门">{{ launchPreview.bizDeptName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="系统负责人">{{ launchPreview.systemOwnerName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="模块负责人">{{ launchPreview.subsystemOwnerName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="等保级别">{{ launchPreview.certLevel || '-' }}</el-descriptions-item>
            <el-descriptions-item label="互联网暴露">{{ internetFacingLabel(launchPreview.internetFacing) }}</el-descriptions-item>
          </el-descriptions>
        </el-form-item>
        <el-form-item label="下一阶段处理人">
          <div v-if="launchPreview" class="next-handler">
            发起后进入「<strong>{{ launchPreview.nextStageName || launchPreview.nextStageCode || '修复中' }}</strong>」，
            处理人：<strong>{{ launchPreview.nextHandlerName || '-' }}</strong>
            <span v-if="launchPreview.nextHandlerSource" class="muted">（{{ launchPreview.nextHandlerSource }}）</span>
            <span v-if="launchPreview.workflowName" class="muted">
              · 流程 {{ launchPreview.workflowName }}
              <template v-if="launchPreview.bindingRuleName">（命中规则「{{ launchPreview.bindingRuleName }}」）</template>
              <template v-else-if="launchPreview.workflowMatchSource === 'DEFAULT'">（默认流程）</template>
            </span>
          </div>
        </el-form-item>
        <el-form-item label="纳入漏洞">
          <el-table :data="launchEligibleRows" size="small" stripe max-height="240" empty-text="暂无可发起漏洞">
            <el-table-column prop="vulnId" label="ID" width="80" />
            <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
            <el-table-column label="级别" width="90">
              <template #default="{ row }">
                <el-tag v-if="row.severityLevel" :type="severityTagType(row.severityLevel)" size="small">
                  {{ severityLabel(row.severityLevel) }}
                </el-tag>
                <span v-else>-</span>
              </template>
            </el-table-column>
            <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
          </el-table>
          <p v-if="launchPreview" class="muted tight" style="margin-top:6px">
            可发起 {{ launchPreview.eligibleCount }} 条
            · 跳过 {{ launchPreview.skippedCount }} 条
            · 合计 {{ launchPreview.totalCount }} 条
          </p>
        </el-form-item>
        <el-form-item v-if="launchPreview?.skipSamples?.length" label="将跳过">
          <ul class="import-errors">
            <li v-for="(s, i) in launchPreview.skipSamples.slice(0, 12)" :key="i">
              #{{ s.vulnId }} {{ s.title }} — {{ s.reason }}
            </li>
            <li v-if="launchPreview.skipSamples.length > 12">
              …其余 {{ launchPreview.skipSamples.length - 12 }} 条略
            </li>
          </ul>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="launchRemark" type="textarea" :rows="2" placeholder="可选" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="launchVisible = false">取消</el-button>
        <el-button
          type="primary"
          :loading="launching || launchPreviewing"
          :disabled="!launchPreview?.eligibleCount"
          @click="doLaunch"
        >
          确认发起
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="batchVisible" title="批量处置" width="420px">
      <el-form label-width="90px">
        <el-form-item label="已选条数">{{ selectedIds.length }}</el-form-item>
        <el-form-item label="目标状态">
          <el-select v-model="batchStatus" style="width: 100%">
            <el-option v-for="s in statusOptions" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="batchVisible = false">取消</el-button>
        <el-button type="primary" :loading="acting" @click="doBatch">确定</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="baselineBatchVisible" title="批量加入基线" width="480px" destroy-on-close>
      <el-form label-width="100px">
        <el-form-item label="已选条数">{{ selectedIds.length }}</el-form-item>
        <el-form-item label="目标基线" required>
          <el-select v-model="baselineBatchId" filterable placeholder="选择生效中基线" style="width: 100%">
            <el-option
              v-for="b in baselineOptions"
              :key="b.id"
              :label="`${b.name}（${b.scopeType === 'APP_SYSTEM' ? '系统' : '系统模块'} · ${b.scopeName || b.scopeId}）`"
              :value="b.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="计划修复日">
          <el-date-picker v-model="baselineBatchPlanFix" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="计划说明">
          <el-input v-model="baselineBatchNote" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="baselineBatchVisible = false">取消</el-button>
        <el-button type="primary" :loading="baselineBatchSaving" @click="doBaselineBatch">加入</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="importVisible" title="Excel 批量导入漏洞" width="560px" destroy-on-close>
      <div class="import-actions">
        <el-button @click="onDownloadTemplate">下载模板与示例</el-button>
        <el-upload
          :show-file-list="false"
          :auto-upload="false"
          accept=".xlsx"
          :on-change="onImportFile"
        >
          <el-button type="primary" :loading="importing">选择文件并导入</el-button>
        </el-upload>
      </div>
      <div v-if="importResult" class="import-result">
        <p>
          成功 <strong>{{ importResult.success }}</strong>，
          跳过 <strong>{{ importResult.skipped }}</strong>，
          失败 <strong>{{ importResult.failed }}</strong>
        </p>
        <ul v-if="importResult.errors?.length" class="import-errors">
          <li v-for="(e, i) in importResult.errors.slice(0, 20)" :key="i">{{ e }}</li>
          <li v-if="importResult.errors.length > 20">…其余 {{ importResult.errors.length - 20 }} 条略</li>
        </ul>
      </div>
    </el-dialog>

    <el-dialog v-model="colDlg" title="列设置" width="520px" destroy-on-close>
      <div class="col-draft-list">
        <div
          v-for="(item, i) in colDraft"
          :key="item.key"
          class="col-draft-row"
          :class="{
            'is-dragging': colDragFrom === i,
            'is-hidden-col': !item.visible,
            'drop-before': colDropAt === i && colDropSide === 'before',
            'drop-after': colDropAt === i && colDropSide === 'after',
          }"
          draggable="true"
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
              :disabled="item.required"
              inline-prompt
              active-text="显示"
              inactive-text="隐藏"
            />
          </div>
        </div>
      </div>
      <template #footer>
        <el-button @click="resetCols" :loading="colSaving">恢复默认</el-button>
        <el-button @click="colDlg = false">取消</el-button>
        <el-button type="primary" :loading="colSaving" @click="saveCols">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="reportVisible" title="生成漏洞报告" width="480px" destroy-on-close>
      <el-form label-width="88px">
        <el-form-item label="范围">
          <el-radio-group v-model="reportMode">
            <el-radio value="SELECTION" :disabled="!selectedIds.length">已选 {{ selectedIds.length }} 条</el-radio>
            <el-radio value="FILTER">当前筛选结果</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="标题">
          <el-input v-model="reportTitle" maxlength="120" show-word-limit placeholder="可选" />
        </el-form-item>
        <ExportFormatField v-model="reportFormats" />
      </el-form>
      <template #footer>
        <el-button @click="reportVisible = false">取消</el-button>
        <el-button type="primary" :loading="reportSaving" @click="generateReport">生成</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="vptDlg" title="计算处置优先级" width="560px" destroy-on-close>
      <el-form label-width="108px">
        <el-form-item label="范围">
          <el-select v-model="vptScope" style="width: 100%">
            <el-option label="应用系统" value="SYSTEM" />
            <el-option label="扫描任务" value="TASK" />
            <el-option label="单条漏洞" value="VULN" />
            <el-option label="全部漏洞" value="ALL" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="vptScope !== 'ALL'" label="编号">
          <el-input v-model="vptCode" :placeholder="vptPlaceholder" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="vptDlg = false">关闭</el-button>
        <el-button type="primary" :loading="vptSaving" @click="submitVpt">开始计算</el-button>
      </template>
    </el-dialog>

    <VulnEditDialog v-model:visible="editVisible" :vuln-id="editId" @saved="onEdited" />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  batchDisposition,
  downloadVulnImportTemplate,
  importVulnerabilitiesExcel,
  launchBatchWorkOrder,
  listVulnerabilities,
  previewBatchWorkOrderLaunch,
  recalculateVpt,
  updateDisposition,
  deleteVulnerability,
  type ExcelImportResult,
  type RemReportPreview,
  type RemReportEligibleItem,
  type Vulnerability,
} from '@/api/vuln'
import { listAppSystems, listAppSubsystems, type AppSubsystem, type AppSystem } from '@/api/asset'
import { addBaselineItemsBatch, listBaselines, type VulnBaseline } from '@/api/baseline'
import { listToolInstances, type ToolInstance } from '@/api/discovery'
import { ArrowDown, CircleCheck, CircleClose, Delete, EditPen, Promotion, Rank, Setting, View } from '@element-plus/icons-vue'
import VulnEditDialog from '@/components/vuln/VulnEditDialog.vue'
import { listVulnTags, type VulnTag } from '@/api/tag'
import { tagChipStyle } from '@/utils/tagStyle'
import { createVulnListReport, downloadExportReport } from '@/api/report'
import ExportFormatField from '@/components/report/ExportFormatField.vue'
import QueryFilterBar, { type FilterCondition, type FilterField } from '@/components/query/QueryFilterBar.vue'
import { getRegulatoryOptions, type CodeLabel } from '@/api/regulatory'
import { useUserStore } from '@/stores/user'
import { usePermission } from '@/composables/usePermission'
import {
  buildDraft,
  keysFromDraft,
  useVulnListColumns,
  type VulnListColDraft,
} from '@/composables/useVulnListColumns'
import { formatDateTime } from '@/utils/datetime'
import { SEVERITY_OPTIONS, severityLabel, severityTagType } from '@/utils/severity'
import type { UploadFile } from 'element-plus'

const { can, canAny } = usePermission()
const canEditRow = computed(() => can('vuln.list.edit') || can('vuln.list.create'))
const canDisposition = computed(() => can('vuln.list.disposition'))
const canCloseRow = computed(() => canAny('vuln.list.disposition', 'vuln.list.forceDisposition'))
const closedStatuses = ['CLOSED', 'FALSE_POSITIVE', 'ACCEPTED']
function canCloseStatus(row: Vulnerability) {
  return !closedStatuses.includes(row.dispositionStatus)
}
const opsColWidth = computed(() => {
  let n = 1
  if (canEditRow.value) n += 1
  if (canDisposition.value) n += 2
  if (canCloseRow.value) n += 1
  if (can('vuln.list.delete')) n += 1
  return 36 + n * 28
})
const user = useUserStore()
const router = useRouter()
const route = useRoute()

const statusOptions = [
  { value: 'PENDING', label: '未处置' },
  { value: 'OPEN', label: '未关闭' },
  { value: 'IN_PROGRESS', label: '处置中' },
  { value: 'FIXED', label: '已修复' },
  { value: 'CLOSED', label: '已关闭' },
  { value: 'FALSE_POSITIVE', label: '误报标记' },
  { value: 'ACCEPTED', label: '风险接受标记' },
]

const rows = ref<Vulnerability[]>([])
const total = ref(0)
const totalKnown = ref(true)
const pageMessage = ref('')
const pagerTotal = computed(() => {
  if (totalKnown.value) return total.value
  if (rows.value.length >= size) return (page.value + 2) * size
  return page.value * size + rows.value.length
})
const page = ref(0)
const size = 20
const loading = ref(false)
const acting = ref(false)
const selectedIds = ref<number[]>([])
const selectedRows = ref<Vulnerability[]>([])
const batchVisible = ref(false)
const batchStatus = ref('IN_PROGRESS')
const baselineBatchVisible = ref(false)
const baselineBatchSaving = ref(false)
const baselineBatchId = ref<number | undefined>()
const baselineBatchPlanFix = ref<string | undefined>()
const baselineBatchNote = ref('')
const baselineOptions = ref<VulnBaseline[]>([])
const editVisible = ref(false)
const editId = ref<number | null>(null)
const importVisible = ref(false)
const vptDlg = ref(false)
const vptScope = ref<'SYSTEM' | 'TASK' | 'VULN' | 'ALL'>('SYSTEM')
const vptCode = ref('')
const vptSaving = ref(false)
const vptPlaceholder = computed(() => {
  if (vptScope.value === 'SYSTEM') return '系统编码或数字主键'
  if (vptScope.value === 'TASK') return '任务编号 TSK- 或数字主键'
  return '漏洞编号 VUL- 或数字主键'
})
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)
const launchVisible = ref(false)
const launchMode = ref<'SELECTION' | 'FILTER'>('SELECTION')
const launchRemark = ref('')
const launchTitle = ref('')
const launchTitleTouched = ref(false)
const launchPreview = ref<RemReportPreview | null>(null)
const launchError = ref('')
const launchPreviewing = ref(false)
const launching = ref(false)

const appSystems = ref<AppSystem[]>([])
const appSubsystems = ref<AppSubsystem[]>([])
const toolInstances = ref<ToolInstance[]>([])
const tagOptions = ref<VulnTag[]>([])
const {
  visibleCols,
  pool,
  hasPref,
  savedKeys,
  reload: reloadColumns,
  save: saveColumns,
  reset: resetColumns,
} = useVulnListColumns()
const colDlg = ref(false)
const colSaving = ref(false)
const colDraft = ref<VulnListColDraft[]>([])
const colDragFrom = ref<number | null>(null)
const colDropAt = ref<number | null>(null)
const colDropSide = ref<'before' | 'after' | null>(null)
const reportVisible = ref(false)
const reportFormats = ref<string[]>(['xlsx'])
const reportSaving = ref(false)
const reportMode = ref<'SELECTION' | 'FILTER'>('FILTER')
const reportTitle = ref('')

const keyword = ref('')
const conditions = ref<FilterCondition[]>([])

const regulatorySources = ref<CodeLabel[]>([])

function regulatorySourceLabel(code?: string) {
  if (!code) return ''
  const hit = regulatorySources.value.find((o) => o.value === code)
  return hit ? ` · ${hit.label}` : ''
}

function whitelistMark(row: { whitelistExpiresAt?: string }) {
  if (!row.whitelistExpiresAt) return '已加白'
  const days = calendarDaysLeft(row.whitelistExpiresAt)
  if (days <= 0) return '白名单今天到期'
  return `已加白 · 剩余 ${days} 天`
}

function calendarDaysLeft(iso: string) {
  const end = new Date(iso)
  const today = new Date()
  const startUtc = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())
  const endUtc = Date.UTC(end.getFullYear(), end.getMonth(), end.getDate())
  return Math.round((endUtc - startUtc) / 86400000)
}

function isWhitelistedEffective(row: { whitelisted?: boolean; whitelistExpiresAt?: string }) {
  if (!row.whitelisted) return false
  if (!row.whitelistExpiresAt) return true
  return new Date(row.whitelistExpiresAt).getTime() > Date.now()
}

type StatusMark = { key: string; label: string; type?: 'success' | 'info' | 'warning' | 'danger'; effect?: 'plain' | 'dark' }

function statusMarks(row: {
  falsePositiveMark?: boolean
  riskAcceptedMark?: boolean
  inBaseline?: boolean
  regulatory?: boolean
  regulatorySource?: string
  whitelisted?: boolean
  whitelistExpiresAt?: string
}): StatusMark[] {
  const marks: StatusMark[] = []
  if (row.falsePositiveMark) marks.push({ key: 'fp', label: '误报', type: 'warning' })
  if (row.riskAcceptedMark) marks.push({ key: 'ra', label: '接受', type: 'warning', effect: 'plain' })
  if (row.inBaseline) marks.push({ key: 'bl', label: '基线', type: 'success', effect: 'plain' })
  if (isWhitelistedEffective(row)) {
    marks.push({ key: 'wl', label: whitelistMark(row), type: row.whitelistExpiresAt ? 'warning' : 'info', effect: 'plain' })
  }
  if (row.regulatory) {
    marks.push({
      key: 'rg',
      label: `监管${regulatorySourceLabel(row.regulatorySource)}`.trim(),
      type: 'danger',
      effect: 'plain',
    })
  }
  return marks
}

const subsystemOptions = computed(() => {
  const groups = conditions.value
    .filter((c) => c.field === 'appSystemId' && c.op === 'in' && Array.isArray(c.value) && c.value.length)
    .map((c) => new Set((c.value as string[]).map((id) => Number(id))))
  let rows = appSubsystems.value
  if (groups.length) {
    const ids = groups.reduce((acc, set) => new Set([...acc].filter((id) => set.has(id))))
    rows = rows.filter((s) => ids.has(s.appSystemId))
  }
  return rows.map((s) => ({ label: s.name, value: String(s.id) }))
})

const filterFields = computed<FilterField[]>(() => [
  {
    key: 'severity',
    label: '严重级别',
    type: 'enum',
    options: [{ label: '高危及以上', value: 'HIGH_PLUS' }, ...SEVERITY_OPTIONS.map((o) => ({ label: o.label, value: o.value }))],
  },
  {
    key: 'vptLevel',
    label: '处置优先级',
    type: 'enum',
    options: [
      { label: 'P0', value: 'P0' },
      { label: 'P1', value: 'P1' },
      { label: 'P2', value: 'P2' },
      { label: 'P3', value: 'P3' },
      { label: '未计算', value: 'NONE' },
    ],
  },
  { key: 'dispositionStatus', label: '处置状态', type: 'enum', options: statusOptions },
  { key: 'inBaseline', label: '安全基线', type: 'enum', options: [{ label: '在基线中', value: 'true' }, { label: '不在基线', value: 'false' }] },
  { key: 'whitelisted', label: '白名单', type: 'enum', options: [{ label: '已加白', value: 'true' }, { label: '未加白', value: 'false' }] },
  { key: 'regulatory', label: '监管漏洞', type: 'enum', options: [{ label: '是监管漏洞', value: 'true' }, { label: '非监管漏洞', value: 'false' }] },
  { key: 'regulatorySource', label: '监管来源', type: 'enum', options: regulatorySources.value.map((o) => ({ label: o.label, value: o.value })) },
  { key: 'appSystemId', label: '应用系统', type: 'enum', options: appSystems.value.map((s) => ({ label: s.name, value: String(s.id) })) },
  { key: 'appSubsystemId', label: '系统模块', type: 'enum', options: subsystemOptions.value },
  { key: 'toolInstanceId', label: '发现工具', type: 'enum', options: toolOptions.value.map((t) => ({ label: t.name, value: t.code })) },
  { key: 'updatedAt', label: '更新时间', type: 'time' },
  { key: 'cveId', label: 'CVE', type: 'string' },
  { key: 'vulnType', label: '漏洞类型', type: 'string' },
  { key: 'location', label: '发现位置', type: 'string' },
  { key: 'tagId', label: '标签', type: 'enum', options: tagOptions.value.map((t) => ({ label: t.name, value: String(t.id) })) },
])

function activeConditions() {
  return conditions.value
    .filter((cond) => {
      if (Array.isArray(cond.value)) return cond.value.length > 0
      return cond.value.trim() !== ''
    })
    .map(({ field, op, value }) => ({ field, op, value }))
}

function singleSubsystemId() {
  const groups = conditions.value
    .filter((c) => c.field === 'appSubsystemId' && c.op === 'in' && Array.isArray(c.value) && c.value.length)
    .map((c) => new Set(c.value as string[]))
  if (!groups.length) return undefined
  const ids = [...groups.reduce((acc, set) => new Set([...acc].filter((id) => set.has(id))))]
  return ids.length === 1 ? Number(ids[0]) : undefined
}

/** 注册工具实例 + 模拟数据常用编码 */
const toolOptions = computed(() => {
  const map = new Map<string, string>()
  for (const t of toolInstances.value) {
    map.set(t.code, t.name || t.code)
  }
  if (!map.has('excel-import')) map.set('excel-import', 'Excel 导入')
  if (!map.has('manual')) map.set('manual', '手工录入')
  return [...map.entries()].map(([code, name]) => ({ code, name }))
})

function statusLabel(code: string) {
  return statusOptions.find((s) => s.value === code)?.label || code
}

function isSlaOverdue(row: Vulnerability) {
  if (row.slaOnHold) return false
  if (!row.slaDueAt) return false
  if (row.dispositionStatus === 'CLOSED' || row.dispositionStatus === 'FALSE_POSITIVE' || row.dispositionStatus === 'ACCEPTED') {
    return false
  }
  const today = new Date()
  const iso = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`
  return row.slaDueAt < iso
}

function customCell(row: Vulnerability, key: string) {
  const raw = row.customFields?.[key]
  if (raw == null || raw === '') return '-'
  if (typeof raw === 'string') return raw
  try {
    return JSON.stringify(raw)
  } catch {
    return String(raw)
  }
}

function textCell(row: Vulnerability, key: string) {
  const value = (row as unknown as Record<string, unknown>)[key]
  if (value == null || value === '') return '-'
  return String(value)
}

function onToolbarCommand(command: string) {
  if (command === 'entry') router.push('/vulnerabilities/entry')
  else if (command === 'import') openImport()
  else if (command === 'launch') openLaunch()
  else if (command === 'batch') openBatch()
  else if (command === 'baseline') openBaselineBatch()
  else if (command === 'report') openReportDlg()
  else if (command === 'vpt') vptDlg.value = true
}

function openReportDlg() {
  reportMode.value = selectedIds.value.length ? 'SELECTION' : 'FILTER'
  reportTitle.value = ''
  reportFormats.value = ['xlsx']
  reportVisible.value = true
}

async function generateReport() {
  if (reportMode.value === 'SELECTION' && !selectedIds.value.length) {
    ElMessage.warning('请先勾选漏洞')
    return
  }
  if (!reportFormats.value.length) {
    ElMessage.warning('请至少选择一种导出格式')
    return
  }
  reportSaving.value = true
  try {
    const { data } = await createVulnListReport({
      mode: reportMode.value,
      ids: reportMode.value === 'SELECTION' ? selectedIds.value : undefined,
      title: reportTitle.value.trim() || undefined,
      formats: reportFormats.value,
      filters: {
        keyword: keyword.value || undefined,
        conditions: activeConditions(),
      },
    })
    reportVisible.value = false
    ElMessage.success(`已生成 ${data.itemCount} 条`)
    await downloadExportReport(data.id, data.downloadName)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    reportSaving.value = false
  }
}

function openColDlg() {
  colDraft.value = buildDraft(hasPref.value ? savedKeys.value || [] : undefined, pool.value)
  colDlg.value = true
}

function onColDragStart(index: number, e: DragEvent) {
  colDragFrom.value = index
  colDropAt.value = null
  colDropSide.value = null
  e.dataTransfer?.setData('text/plain', colDraft.value[index]?.key || String(index))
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
    const copy = [...colDraft.value]
    const [item] = copy.splice(from, 1)
    copy.splice(to, 0, item)
    colDraft.value = copy
  }
  clearColDrag()
}

function onColDragEnd() {
  clearColDrag()
}

async function saveCols() {
  colSaving.value = true
  try {
    await saveColumns(keysFromDraft(colDraft.value))
    colDlg.value = false
    ElMessage.success('列设置已保存')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    colSaving.value = false
  }
}

async function resetCols() {
  colSaving.value = true
  try {
    await resetColumns()
    colDlg.value = false
    ElMessage.success('已恢复默认列')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    colSaving.value = false
  }
}

function internetFacingLabel(v?: boolean | null) {
  if (v === true) return '是'
  if (v === false) return '否'
  return '-'
}

const launchEligibleRows = computed<RemReportEligibleItem[]>(() => {
  if (launchPreview.value?.eligibleItems?.length) {
    return launchPreview.value.eligibleItems
  }
  if (launchMode.value === 'SELECTION') {
    return selectedRows.value.map((r) => ({
      vulnId: r.id,
      title: r.title,
      severityLevel: r.severityLevel,
      vendorVulnId: r.vendorVulnId,
      location: r.location,
      dispositionStatus: r.dispositionStatus,
    }))
  }
  return []
})

async function loadFilterOptions() {
  try {
    const [sys, sub, tools, reg, tags] = await Promise.all([
      listAppSystems(),
      listAppSubsystems(),
      listToolInstances(),
      getRegulatoryOptions().catch(() => ({ data: { sourceTypes: [] as CodeLabel[] } })),
      listVulnTags(false).catch(() => ({ data: [] as VulnTag[] })),
    ])
    appSystems.value = sys.data
    appSubsystems.value = sub.data
    toolInstances.value = tools.data
    regulatorySources.value = reg.data.sourceTypes || []
    tagOptions.value = tags.data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function load() {
  loading.value = true
  try {
    const { data } = await listVulnerabilities({
      page: page.value,
      size,
      keyword: keyword.value || undefined,
      conditions: JSON.stringify(activeConditions()),
    })
    rows.value = data.content
    totalKnown.value = data.totalKnown !== false
    total.value = data.totalElements
    pageMessage.value = data.pageMessage || ''
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function search() {
  page.value = 0
  load()
}

function resetFilters() {
  keyword.value = ''
  conditions.value = []
  if (Object.keys(route.query).length) {
    router.replace({ path: route.path })
    return
  }
  search()
}

function onPage(p: number) {
  page.value = p - 1
  load()
}

function onSelect(rowsSel: Vulnerability[]) {
  selectedIds.value = rowsSel.map((r) => r.id)
  selectedRows.value = rowsSel
}

function goDetail(row: Vulnerability) {
  router.push(`/vulnerabilities/${row.id}`)
}

function openEdit(row: Vulnerability) {
  editId.value = row.id
  editVisible.value = true
}

function onEdited() {
  load()
}

async function setStatus(row: Vulnerability, status: string, forceClose = false) {
  try {
    await ElMessageBox.confirm(`确认将「${row.title}」更新为 ${statusLabel(status)}？`, '处置确认')
    await updateDisposition(row.id, forceClose ? { dispositionStatus: status, forceClose: true } : status)
    ElMessage.success('已更新')
    load()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error((e as Error).message)
  }
}

async function onDelete(row: Vulnerability) {
  try {
    await ElMessageBox.confirm(
      `确认删除漏洞「${row.title}」？删除后列表不可见（逻辑删除）。若存在活跃工单须先结束工单。`,
      '删除确认',
      { type: 'warning' },
    )
    await deleteVulnerability(row.id)
    ElMessage.success('已删除')
    load()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error((e as Error).message)
  }
}

function openLaunch() {
  launchPreview.value = null
  launchError.value = ''
  launchRemark.value = ''
  launchTitle.value = ''
  launchTitleTouched.value = false
  launchMode.value = selectedIds.value.length ? 'SELECTION' : 'FILTER'
  launchVisible.value = true
}

function buildLaunchFilter() {
  const conds = activeConditions()
  if (!conds.some((c) => c.field === 'dispositionStatus')) {
    conds.push({ field: 'dispositionStatus', op: 'in', value: ['PENDING'] })
  }
  return {
    keyword: keyword.value || undefined,
    conditions: conds,
    appSubsystemId: singleSubsystemId(),
  }
}

function buildLaunchBody() {
  const title = launchTitle.value.trim() || undefined
  if (launchMode.value === 'SELECTION') {
    return {
      mode: 'SELECTION' as const,
      ids: selectedIds.value,
      remark: launchRemark.value || undefined,
      title,
    }
  }
  return {
    mode: 'FILTER' as const,
    filter: buildLaunchFilter(),
    remark: launchRemark.value || undefined,
    title,
  }
}

async function doLaunchPreview() {
  if (launchMode.value === 'SELECTION' && !selectedIds.value.length) {
    launchError.value = '请先勾选漏洞'
    launchPreview.value = null
    return
  }
  if (launchMode.value === 'FILTER' && singleSubsystemId() == null) {
    launchError.value = '请只选择一个系统模块'
    launchPreview.value = null
    return
  }
  launchPreviewing.value = true
  launchPreview.value = null
  launchError.value = ''
  try {
    const { data } = await previewBatchWorkOrderLaunch(buildLaunchBody())
    launchPreview.value = data
    if (!launchTitleTouched.value || !launchTitle.value.trim()) {
      launchTitle.value = data.suggestedTitle || launchTitle.value
    }
    if (!data.eligibleCount) {
      launchError.value = '没有可发起的漏洞，请查看下方跳过原因。'
    }
  } catch (e) {
    launchError.value = (e as Error).message || '无法发起处置工单'
    launchPreview.value = null
  } finally {
    launchPreviewing.value = false
  }
}

async function doLaunch() {
  if (launchMode.value === 'SELECTION' && !selectedIds.value.length) {
    launchError.value = '请先勾选漏洞'
    return
  }
  if (launchMode.value === 'FILTER' && singleSubsystemId() == null) {
    launchError.value = '请只选择一个系统模块'
    return
  }
  if (!launchTitle.value.trim()) {
    launchError.value = '请填写工单名称。'
    return
  }
  launching.value = true
  launchError.value = ''
  try {
    const { data } = await launchBatchWorkOrder(buildLaunchBody())
    ElMessage.success(
      data.ticketNo
        ? `已发起处置工单 ${data.ticketNo}：成功 ${data.successCount} 条` +
          (data.assigneeName ? `，当前处理人 ${data.assigneeName}` : '')
        : `已发起：成功 ${data.successCount} 条`,
    )
    launchVisible.value = false
    load()
    if (data.workOrderId) {
      router.push(`/work-orders/${data.workOrderId}`)
    }
  } catch (e) {
    launchError.value = (e as Error).message || '发起失败'
  } finally {
    launching.value = false
  }
}

function openBatch() {
  batchVisible.value = true
}

async function openBaselineBatch() {
  if (!selectedIds.value.length) {
    ElMessage.warning('请先勾选漏洞')
    return
  }
  baselineBatchId.value = undefined
  baselineBatchPlanFix.value = undefined
  baselineBatchNote.value = ''
  try {
    const { data } = await listBaselines({ status: 'ACTIVE', size: 100 })
    baselineOptions.value = data.content || []
    if (!baselineOptions.value.length) {
      ElMessage.warning('暂无生效中基线')
      return
    }
    baselineBatchVisible.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function doBaselineBatch() {
  if (!baselineBatchId.value) {
    ElMessage.warning('请选择基线')
    return
  }
  baselineBatchSaving.value = true
  try {
    const { data } = await addBaselineItemsBatch(baselineBatchId.value, {
      vulnerabilityIds: selectedIds.value,
      planFixAt: baselineBatchPlanFix.value || undefined,
      planNote: baselineBatchNote.value || undefined,
    })
    ElMessage.success(`已加入 ${data.added} 条，跳过 ${data.skipped} 条`)
    baselineBatchVisible.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    baselineBatchSaving.value = false
  }
}

function openImport() {
  importResult.value = null
  importVisible.value = true
}

async function submitVpt() {
  const scope = vptScope.value
  const raw = vptCode.value.trim()
  const body: { scope: typeof scope; id?: number; code?: string } = { scope }
  if (scope !== 'ALL') {
    if (!raw) {
      ElMessage.warning('请填写编号')
      return
    }
    if (/^\d+$/.test(raw)) body.id = Number(raw)
    else body.code = raw
  }
  vptSaving.value = true
  try {
    const { data } = await recalculateVpt(body)
    ElMessage.success(`已提交计算 #${data.runId}，完成后刷新列表`)
    vptDlg.value = false
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    vptSaving.value = false
  }
}

async function onDownloadTemplate() {
  try {
    await downloadVulnImportTemplate()
    ElMessage.success('模板已下载')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function onImportFile(file: UploadFile) {
  const raw = file.raw
  if (!raw) return
  importing.value = true
  importResult.value = null
  try {
    const { data } = await importVulnerabilitiesExcel(raw)
    importResult.value = data
    if (data.success > 0) {
      ElMessage.success(`成功导入 ${data.success} 条`)
      load()
    } else if (data.failed === 0 && data.skipped > 0) {
      ElMessage.info(`全部跳过（已存在）${data.skipped} 条`)
    } else {
      ElMessage.warning('导入完成，请查看失败明细')
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importing.value = false
  }
}

async function doBatch() {
  acting.value = true
  try {
    const { data } = await batchDisposition(selectedIds.value, batchStatus.value)
    ElMessage.success(`已更新 ${data.updated} 条`)
    batchVisible.value = false
    load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

function upsertCondition(field: string, value: string) {
  const rest = conditions.value.filter((c) => c.field !== field)
  conditions.value = [...rest, { id: crypto.randomUUID(), field, op: 'in', value: [value] }]
}

function applyRouteQuery() {
  const q = route.query
  const next: FilterCondition[] = []
  const push = (field: string, op: string, value: FilterCondition['value']) => {
    next.push({ id: crypto.randomUUID(), field, op, value })
  }
  if (typeof q.keyword === 'string') keyword.value = q.keyword
  else keyword.value = ''
  if (typeof q.severity === 'string' && q.severity) push('severity', 'in', [q.severity])
  if (typeof q.dispositionStatus === 'string' && q.dispositionStatus) push('dispositionStatus', 'in', [q.dispositionStatus])
  if (typeof q.appSystemId === 'string' && q.appSystemId) push('appSystemId', 'in', [q.appSystemId])
  if (typeof q.projectAssetId === 'string' && q.projectAssetId) push('projectAssetId', 'in', [q.projectAssetId])
  if (q.regulatory === 'true' || q.regulatory === 'false') push('regulatory', 'in', [String(q.regulatory)])
  if (q.stockExempt === '1') push('stockExempt', 'eq', '1')
  if (typeof q.createdFrom === 'string' && q.createdFrom) push('createdAt', 'gte', q.createdFrom)
  if (typeof q.createdTo === 'string' && q.createdTo) push('createdAt', 'lte', q.createdTo)
  if (typeof q.title === 'string' && q.title) push('title', 'eq', q.title)
  if (Object.keys(q).length) conditions.value = next
}

onMounted(async () => {
  applyRouteQuery()
  page.value = 0
  await Promise.all([loadFilterOptions(), reloadColumns()])
  load()
})
watch(
  () => route.query,
  () => {
    applyRouteQuery()
    page.value = 0
    load()
  },
)
watch(() => user.username, async () => {
  page.value = 0
  await reloadColumns()
  load()
})
watch(launchVisible, (open) => {
  if (open) void doLaunchPreview()
})
watch(launchMode, () => {
  if (launchVisible.value) void doLaunchPreview()
})
</script>

<style scoped>
.pager-line {
  margin-top: 14px;
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 12px;
}
.pager-hint {
  color: var(--muted);
  font-size: 12px;
}
.filter-card :deep(.el-card__body) {
  padding-bottom: 6px;
}
.import-actions {
  display: flex;
  gap: 12px;
  align-items: center;
  margin-bottom: 12px;
}
.import-result {
  margin-top: 8px;
  padding: 10px 12px;
  background: var(--el-fill-color-light);
  border-radius: 6px;
  font-size: 13px;
}
.form-hint {
  margin-top: 6px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
  line-height: 1.5;
}
.import-errors {
  margin: 8px 0 0;
  padding-left: 18px;
  color: var(--el-color-danger);
  max-height: 180px;
  overflow: auto;
}
.launch-sys {
  width: 100%;
}
.next-handler {
  line-height: 1.6;
  font-size: 13px;
}
.muted {
  color: var(--el-text-color-secondary);
}
.tight {
  margin: 0;
  font-size: 13px;
}
.col-draft-list {
  max-height: 420px;
  overflow: auto;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 6px;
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
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.col-vis {
  flex-shrink: 0;
  cursor: default;
}
.col-vis :deep(.el-switch) {
  --el-switch-on-color: var(--el-color-primary);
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
  box-shadow: 0 0 0 3px var(--el-color-primary-light-7);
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
.row-ops {
  display: inline-flex;
  align-items: center;
  gap: 0;
}
.op-slot {
  display: inline-flex;
  width: 28px;
  justify-content: center;
}
.op-slot :deep(.el-button) {
  padding: 0;
  height: 22px;
  width: 22px;
}
.ops-header {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}
.col-gear {
  height: 22px;
  width: 22px;
  padding: 0;
  color: var(--el-text-color-secondary);
}
.col-gear:hover {
  color: var(--el-color-primary);
}
.selection-bar {
  margin-bottom: 8px;
  font-size: 13px;
  color: #6b7280;
}
.proto-card :deep(.el-table .cell) {
  white-space: nowrap;
}
.status-cell {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  max-width: 100%;
  vertical-align: middle;
}
.status-more {
  cursor: default;
  flex-shrink: 0;
}
.status-tip {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  max-width: 280px;
}
</style>
