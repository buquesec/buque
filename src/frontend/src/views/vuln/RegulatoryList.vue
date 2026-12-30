<template>
  <div class="page">
    <div class="page-topbar">
      <div class="title-with-help">
        <h1>监管漏洞</h1>
        <el-popover placement="bottom-start" :width="380" trigger="hover">
          <template #reference>
            <button type="button" class="help-btn" aria-label="监管漏洞说明">
              <el-icon :size="16"><QuestionFilled /></el-icon>
            </button>
          </template>
          <div class="help-pop">
            <p>按编号关联资产漏洞，亦可手工关联。</p>
            <p v-if="aiEnabled" class="help-note">提取结果为草稿，确认入库后才会创建。</p>
          </div>
        </el-popover>
      </div>
      <div class="toolbar-actions">
        <el-button v-if="can('vuln.regulatory.manage')" type="primary" @click="openCreate">新建监管漏洞</el-button>
        <el-button v-if="can('vuln.regulatory.manage') && aiEnabled" @click="openExtract">通报提取</el-button>
        <el-button v-if="can('vuln.regulatory.manage')" type="primary" plain @click="openImport">Excel 导入</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>

    <div class="page-body">
      <el-card shadow="never" class="proto-card filter-card" style="margin-bottom: 12px">
        <el-form class="filter-form" label-width="80px" @submit.prevent>
          <div class="filter-grid">
            <el-form-item label="关键词">
              <el-input
                v-model="filters.keyword"
                clearable
                placeholder="标题/文号/CVE/CNVD"
                @keyup.enter="search"
              />
            </el-form-item>
            <el-form-item label="机构">
              <el-select v-model="filters.agency" clearable placeholder="全部" class="filter-ctl">
                <el-option v-for="o in options.agencies" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
            <el-form-item label="来源类型">
              <el-select v-model="filters.sourceType" clearable placeholder="全部" class="filter-ctl">
                <el-option v-for="o in options.sourceTypes" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
            <el-form-item label="等级">
              <el-select v-model="filters.severity" clearable placeholder="全部" class="filter-ctl">
                <el-option v-for="o in options.severities" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="filters.status" clearable placeholder="全部" class="filter-ctl">
                <el-option v-for="o in options.statuses" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
            <el-form-item label="年度">
              <el-input-number
                v-model="filters.applyYear"
                :controls="false"
                :min="2000"
                :max="2100"
                placeholder="全部"
                class="filter-ctl"
              />
            </el-form-item>
            <el-form-item label="通报日期">
              <el-date-picker
                v-model="filters.issuedRange"
                type="daterange"
                value-format="YYYY-MM-DD"
                range-separator="至"
                start-placeholder="开始"
                end-placeholder="结束"
                class="filter-ctl"
              />
            </el-form-item>
            <el-form-item class="filter-actions" label-width="0">
              <el-button type="primary" @click="search">查询</el-button>
              <el-button @click="reset">重置</el-button>
            </el-form-item>
          </div>
        </el-form>
      </el-card>

      <el-card shadow="never" class="proto-card">
        <el-table :data="rows" v-loading="loading" stripe border style="width: 100%">
          <el-table-column prop="regNo" label="监管编号" min-width="140" show-overflow-tooltip />
          <el-table-column prop="title" label="标题" min-width="240" show-overflow-tooltip />
          <el-table-column label="机构" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">{{ row.agencyLabel || row.agency }}</template>
          </el-table-column>
          <el-table-column label="来源" min-width="110" show-overflow-tooltip>
            <template #default="{ row }">{{ row.sourceTypeLabel || row.sourceType }}</template>
          </el-table-column>
          <el-table-column label="等级" width="88">
            <template #default="{ row }">{{ row.severityLabel || row.severity || '-' }}</template>
          </el-table-column>
          <el-table-column prop="cveId" label="CVE" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.cveId || '-' }}</template>
          </el-table-column>
          <el-table-column prop="vendorVulnId" label="厂商编号" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">{{ row.vendorVulnId || '-' }}</template>
          </el-table-column>
          <el-table-column prop="issuedAt" label="通报日期" width="118">
            <template #default="{ row }">{{ row.issuedAt || '-' }}</template>
          </el-table-column>
          <el-table-column prop="hitCount" label="命中" width="70" />
          <el-table-column label="状态" width="88">
            <template #default="{ row }">{{ row.statusLabel || row.status }}</template>
          </el-table-column>
          <el-table-column label="操作" :width="opsColWidth" :fixed="canManage ? 'right' : false">
            <template #default="{ row }">
              <div class="row-ops">
                <RowOp tip="详情" :icon="View" @click="openDetail(row)" />
                <RowOp v-if="canManage" tip="编辑" :icon="EditPen" @click="openEdit(row)" />
                <RowOp v-if="canManage" tip="删除" :icon="Delete" type="danger" @click="onDelete(row)" />
              </div>
            </template>
          </el-table-column>
        </el-table>
        <div class="pager">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next, jumper"
            :total="total"
            :page-size="size"
            :page-sizes="[10, 20, 50]"
            :current-page="page + 1"
            @current-change="(p: number) => { page = p - 1; load() }"
            @size-change="(s: number) => { size = s; page = 0; load() }"
          />
        </div>
      </el-card>
    </div>

    <el-dialog v-model="importVisible" title="Excel 导入监管漏洞" width="560px" destroy-on-close>
      <p class="import-tip">监管编号已存在则跳过；导入后按 CVE / 厂商编号 / CNVD / CNNVD 自动匹配资产漏洞。</p>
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

    <el-dialog v-model="extractVisible" title="监管通报提取" width="960px" destroy-on-close class="extract-dialog">
      <el-alert
        type="warning"
        show-icon
        :closable="false"
        title="提取结果是草稿，不会自动入库。请核对文号、CVE、日期和关联字段，勾选后一次创建。"
        style="margin-bottom: 12px"
      />
      <p class="import-tip">支持 PDF / Word(.docx) / Excel / 文本；扫描件无文字时请粘贴正文。文中多条漏洞会全部列出。</p>
      <el-form label-width="88px">
        <el-form-item label="通报文件">
          <el-upload
            :show-file-list="true"
            :auto-upload="false"
            :limit="1"
            accept=".pdf,.docx,.xlsx,.xls,.txt,.md"
            :on-change="onExtractFile"
            :on-remove="clearExtractFile"
          >
            <el-button>选择文件</el-button>
          </el-upload>
        </el-form-item>
        <el-form-item label="粘贴正文">
          <el-input v-model="extractText" type="textarea" :rows="4" placeholder="可与文件一起提交，或单独粘贴" />
        </el-form-item>
      </el-form>
      <div v-if="extractDrafts.length" class="extract-preview">
        <div class="extract-toolbar">
          <span>
            共 {{ extractDrafts.length }} 条
            <el-tag v-if="extractSuggestion?.model" size="small" effect="plain" style="margin-left: 8px">{{ extractSuggestion.model }}</el-tag>
          </span>
          <div>
            <el-button link type="primary" @click="toggleExtractSelect(true)">全选</el-button>
            <el-button link type="primary" @click="toggleExtractSelect(false)">取消全选</el-button>
          </div>
        </div>
        <p v-if="extractSuggestion?.result?.confidenceNote" class="import-tip">{{ extractSuggestion.result.confidenceNote }}</p>
        <el-table :data="extractDrafts" stripe border size="small" max-height="360" style="width: 100%">
          <el-table-column width="46">
            <template #default="{ row }">
              <el-checkbox v-model="row.selected" />
            </template>
          </el-table-column>
          <el-table-column prop="regNo" label="监管编号" min-width="130" show-overflow-tooltip />
          <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
          <el-table-column label="机构" width="100" show-overflow-tooltip>
            <template #default="{ row }">{{ agencyLabel(row.agency) }}</template>
          </el-table-column>
          <el-table-column label="来源" width="100" show-overflow-tooltip>
            <template #default="{ row }">{{ sourceLabel(row.sourceType) }}</template>
          </el-table-column>
          <el-table-column prop="cveId" label="CVE" min-width="130" show-overflow-tooltip>
            <template #default="{ row }">{{ row.cveId || '-' }}</template>
          </el-table-column>
          <el-table-column label="等级" width="80">
            <template #default="{ row }">{{ severityLabel(row.severity) }}</template>
          </el-table-column>
          <el-table-column prop="docNo" label="文号" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.docNo || '-' }}</template>
          </el-table-column>
          <el-table-column label="操作" width="64" fixed="right">
            <template #default="{ $index }">
              <RowOp tip="修改" :icon="EditPen" @click="openExtractEdit($index)" />
            </template>
          </el-table-column>
        </el-table>
        <div v-if="extractImportResult" class="import-result" style="margin-top: 10px">
          <p>
            成功 <strong>{{ extractImportResult.success }}</strong>，
            跳过 <strong>{{ extractImportResult.skipped }}</strong>，
            失败 <strong>{{ extractImportResult.failed }}</strong>
          </p>
          <ul v-if="extractImportResult.errors?.length" class="import-errors">
            <li v-for="(e, i) in extractImportResult.errors.slice(0, 20)" :key="i">{{ e }}</li>
          </ul>
        </div>
      </div>
      <template #footer>
        <el-button @click="extractVisible = false">取消</el-button>
        <el-button type="primary" :loading="extracting" @click="runExtract">提取</el-button>
        <el-button
          type="success"
          :loading="extractImporting"
          :disabled="!extractSelectedCount"
          @click="importExtracted"
        >入库所选（{{ extractSelectedCount }}）</el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="extractEditVisible"
      title="修改提取草稿"
      width="720px"
      append-to-body
      destroy-on-close
    >
      <el-form label-width="120px">
        <el-form-item label="监管编号" required>
          <el-input v-model="extractEdit.regNo" />
        </el-form-item>
        <el-form-item label="标题" required>
          <el-input v-model="extractEdit.title" />
        </el-form-item>
        <el-form-item label="监管机构" required>
          <el-select v-model="extractEdit.agency" style="width: 100%">
            <el-option v-for="o in options.agencies" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="来源类型" required>
          <el-select v-model="extractEdit.sourceType" style="width: 100%">
            <el-option v-for="o in options.sourceTypes" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="文号">
          <el-input v-model="extractEdit.docNo" />
        </el-form-item>
        <el-form-item label="通报名称">
          <el-input v-model="extractEdit.noticeName" />
        </el-form-item>
        <el-form-item label="通报日期">
          <el-date-picker v-model="extractEdit.issuedAt" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="CVE">
          <el-input v-model="extractEdit.cveId" />
        </el-form-item>
        <el-form-item label="CNVD">
          <el-input v-model="extractEdit.cnvdId" />
        </el-form-item>
        <el-form-item label="CNNVD">
          <el-input v-model="extractEdit.cnnvdId" />
        </el-form-item>
        <el-form-item label="厂商编号">
          <el-input v-model="extractEdit.vendorVulnId" />
        </el-form-item>
        <el-form-item label="监管口径等级">
          <el-select v-model="extractEdit.severity" clearable style="width: 100%">
            <el-option v-for="o in options.severities" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="漏洞类型">
          <el-input v-model="extractEdit.vulnType" />
        </el-form-item>
        <el-form-item label="影响组件">
          <el-input v-model="extractEdit.affectedComponent" />
        </el-form-item>
        <el-form-item label="版本范围">
          <el-input v-model="extractEdit.affectedVersionRange" />
        </el-form-item>
        <el-form-item label="排查截止日期">
          <el-date-picker v-model="extractEdit.investigateDeadline" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="修复截止日期">
          <el-date-picker v-model="extractEdit.fixDeadline" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="适用年度">
          <el-input-number v-model="extractEdit.applyYear" :controls="false" :min="2000" :max="2100" style="width: 160px" />
        </el-form-item>
        <el-form-item label="专项批次">
          <el-input v-model="extractEdit.batchLabel" />
        </el-form-item>
        <el-form-item label="排查范围">
          <el-input v-model="extractEdit.investigateScope" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="整改要求">
          <el-input v-model="extractEdit.remediationReq" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="参考链接">
          <el-input v-model="extractEdit.referenceUrl" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="extractEditVisible = false">取消</el-button>
        <el-button type="primary" @click="saveExtractEdit">保存到列表</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="formDlg" :title="editingId ? '编辑监管漏洞' : '新建监管漏洞'" width="720px" destroy-on-close>
      <el-form label-width="120px">
        <el-form-item label="监管编号" required>
          <el-input v-model="form.regNo" placeholder="台账编号，或工具规则号如 xml:S2068" />
        </el-form-item>
        <el-form-item label="标题" required>
          <el-input v-model="form.title" placeholder="组件 + 漏洞类型" />
        </el-form-item>
        <el-form-item label="监管机构" required>
          <el-select v-model="form.agency" style="width: 100%">
            <el-option v-for="o in options.agencies" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="来源类型" required>
          <el-select v-model="form.sourceType" style="width: 100%">
            <el-option v-for="o in options.sourceTypes" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="文号">
          <el-input v-model="form.docNo" placeholder="如 银保监发〔2023〕xx 号" />
        </el-form-item>
        <el-form-item label="通报名称">
          <el-input v-model="form.noticeName" />
        </el-form-item>
        <el-form-item label="通报日期">
          <el-date-picker v-model="form.issuedAt" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="CVE">
          <el-input v-model="form.cveId" placeholder="CVE-YYYY-NNNN" />
        </el-form-item>
        <el-form-item label="CNVD">
          <el-input v-model="form.cnvdId" />
        </el-form-item>
        <el-form-item label="CNNVD">
          <el-input v-model="form.cnnvdId" />
        </el-form-item>
        <el-form-item label="厂商编号">
          <el-input v-model="form.vendorVulnId" placeholder="与扫描漏洞第三方编号一致，如 xml:S2068；可留空则用监管编号匹配" />
        </el-form-item>
        <el-form-item label="监管口径等级">
          <el-select v-model="form.severity" clearable style="width: 100%">
            <el-option v-for="o in options.severities" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="漏洞类型">
          <el-input v-model="form.vulnType" placeholder="弱口令 / 组件 RCE / 未授权 等" />
        </el-form-item>
        <el-form-item label="影响组件">
          <el-input v-model="form.affectedComponent" />
        </el-form-item>
        <el-form-item label="版本范围">
          <el-input v-model="form.affectedVersionRange" />
        </el-form-item>
        <el-form-item label="排查截止日期">
          <el-date-picker v-model="form.investigateDeadline" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="修复截止日期">
          <el-date-picker v-model="form.fixDeadline" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="适用年度">
          <el-input-number v-model="form.applyYear" :controls="false" :min="2000" :max="2100" style="width: 160px" />
        </el-form-item>
        <el-form-item label="专项批次">
          <el-input v-model="form.batchLabel" placeholder="如 2024 两高一弱" />
        </el-form-item>
        <el-form-item v-if="editingId" label="台账状态">
          <el-select v-model="form.status" style="width: 100%">
            <el-option v-for="o in options.statuses" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="排查范围">
          <el-input v-model="form.investigateScope" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="整改要求">
          <el-input v-model="form.remediationReq" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="参考链接">
          <el-input v-model="form.referenceUrl" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="formDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitForm">{{ editingId ? '保存' : '创建' }}</el-button>
      </template>
    </el-dialog>

    <el-drawer v-model="detailDlg" :title="detailItem ? `监管漏洞 · ${detailItem.regNo}` : '详情'" size="800px">
      <div v-if="detailItem" class="drawer-body">
        <el-descriptions :column="2" border size="small" class="detail-desc">
          <el-descriptions-item label="标题" :span="2">{{ detailItem.title }}</el-descriptions-item>
          <el-descriptions-item label="机构">{{ detailItem.agencyLabel }}</el-descriptions-item>
          <el-descriptions-item label="来源">{{ detailItem.sourceTypeLabel }}</el-descriptions-item>
          <el-descriptions-item label="文号">{{ detailItem.docNo || '-' }}</el-descriptions-item>
          <el-descriptions-item label="通报日期">{{ detailItem.issuedAt || '-' }}</el-descriptions-item>
          <el-descriptions-item label="等级">{{ detailItem.severityLabel || '-' }}</el-descriptions-item>
          <el-descriptions-item label="状态">{{ detailItem.statusLabel }}</el-descriptions-item>
          <el-descriptions-item label="CVE">{{ detailItem.cveId || '-' }}</el-descriptions-item>
          <el-descriptions-item label="厂商编号">{{ detailItem.vendorVulnId || '-' }}</el-descriptions-item>
          <el-descriptions-item label="CNVD">{{ detailItem.cnvdId || '-' }}</el-descriptions-item>
          <el-descriptions-item label="CNNVD">{{ detailItem.cnnvdId || '-' }}</el-descriptions-item>
          <el-descriptions-item label="排查截止">{{ detailItem.investigateDeadline || '-' }}</el-descriptions-item>
          <el-descriptions-item label="修复截止">{{ detailItem.fixDeadline || '-' }}</el-descriptions-item>
          <el-descriptions-item label="年度 / 批次" :span="2">
            {{ [detailItem.applyYear, detailItem.batchLabel].filter(Boolean).join(' · ') || '-' }}
          </el-descriptions-item>
          <el-descriptions-item label="影响组件" :span="2">
            {{ detailItem.affectedComponent || '-' }}
            <span v-if="detailItem.affectedVersionRange">（{{ detailItem.affectedVersionRange }}）</span>
          </el-descriptions-item>
          <el-descriptions-item label="排查范围" :span="2">{{ detailItem.investigateScope || '-' }}</el-descriptions-item>
          <el-descriptions-item label="整改要求" :span="2">{{ detailItem.remediationReq || '-' }}</el-descriptions-item>
        </el-descriptions>

        <div class="hits-toolbar">
          <h3>已命中资产漏洞</h3>
          <div class="hits-actions">
            <el-button v-if="canManage" size="small" @click="onMatch">重新匹配</el-button>
            <el-button v-if="canManage" size="small" type="primary" @click="openAddHit">手工关联</el-button>
          </div>
        </div>
        <el-table :data="hits" v-loading="hitsLoading" stripe border size="small" max-height="420" style="width: 100%">
          <el-table-column label="漏洞" width="88">
            <template #default="{ row }">
              <el-button
                v-if="!row.deleted"
                link
                type="primary"
                @click="$router.push(`/vulnerabilities/${row.vulnerabilityId}`)"
              >查看</el-button>
              <span v-else>#{{ row.vulnerabilityId }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="vulnTitle" label="标题" min-width="200" show-overflow-tooltip />
          <el-table-column label="级别" width="80">
            <template #default="{ row }">{{ row.vulnSeverity || '-' }}</template>
          </el-table-column>
          <el-table-column label="处置" min-width="110" show-overflow-tooltip>
            <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
          </el-table-column>
          <el-table-column label="匹配" width="90">
            <template #default="{ row }">{{ row.matchTypeLabel || row.matchType }}</template>
          </el-table-column>
          <el-table-column prop="cveId" label="CVE" min-width="130" show-overflow-tooltip>
            <template #default="{ row }">{{ row.cveId || '-' }}</template>
          </el-table-column>
          <el-table-column prop="location" label="位置" min-width="140" show-overflow-tooltip>
            <template #default="{ row }">{{ row.location || '-' }}</template>
          </el-table-column>
          <el-table-column label="操作" width="64" v-if="canManage">
            <template #default="{ row }">
              <RowOp tip="解除" :icon="CircleClose" type="danger" @click="onRemoveHit(row)" />
            </template>
          </el-table-column>
        </el-table>
        <div class="pager">
          <el-pagination
            background
            small
            layout="total, prev, pager, next"
            :total="hitsTotal"
            :page-size="hitsSize"
            :current-page="hitsPage + 1"
            @current-change="(p: number) => { hitsPage = p - 1; loadHits() }"
          />
        </div>
      </div>
    </el-drawer>

    <el-dialog v-model="hitDlg" title="手工关联资产漏洞" width="420px" destroy-on-close>
      <el-form label-width="90px">
        <el-form-item label="漏洞 ID" required>
          <el-input v-model="hitVulnId" placeholder="输入漏洞编号" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="hitDlg = false">取消</el-button>
        <el-button type="primary" :loading="hitSaving" @click="submitHit">关联</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox, type UploadFile } from 'element-plus'
import { CircleClose, Delete, EditPen, QuestionFilled, View } from '@element-plus/icons-vue'
import RowOp from '@/components/RowOp.vue'
import {
  addRegulatoryHit,
  createRegulatoryVuln,
  createRegulatoryVulnsBatch,
  deleteRegulatoryVuln,
  downloadRegulatoryImportTemplate,
  getRegulatoryOptions,
  getRegulatoryVuln,
  importRegulatoryVulnsExcel,
  listRegulatoryHits,
  listRegulatoryVulns,
  matchRegulatoryVuln,
  removeRegulatoryHit,
  updateRegulatoryVuln,
  type CodeLabel,
  type ExcelImportResult,
  type RegulatoryHit,
  type RegulatoryVuln,
} from '@/api/regulatory'
import { extractRegulatoryNotice, type AiSuggestion, type NoticeExtractResult } from '@/api/ai'
import { useAiFeature } from '@/composables/useAiFeature'
import { usePermission } from '@/composables/usePermission'

const { can } = usePermission()
const { aiEnabled } = useAiFeature()
const canManage = computed(() => can('vuln.regulatory.manage'))
const opsColWidth = computed(() => (canManage.value ? 120 : 64))
const route = useRoute()
const loading = ref(false)
const rows = ref<RegulatoryVuln[]>([])
const total = ref(0)
const page = ref(0)
const size = ref(20)
const options = reactive({
  agencies: [] as CodeLabel[],
  sourceTypes: [] as CodeLabel[],
  severities: [] as CodeLabel[],
  statuses: [] as CodeLabel[],
})
const filters = reactive({
  keyword: '',
  agency: '',
  sourceType: '',
  severity: '',
  status: 'ACTIVE',
  applyYear: undefined as number | undefined,
  issuedRange: null as [string, string] | null,
})

const formDlg = ref(false)
const editingId = ref<number | null>(null)
const saving = ref(false)
const emptyForm = () => ({
  regNo: '',
  title: '',
  agency: 'PBOC',
  sourceType: 'NOTICE',
  docNo: '',
  noticeName: '',
  issuedAt: '' as string,
  cveId: '',
  cnvdId: '',
  cnnvdId: '',
  vendorVulnId: '',
  severity: '' as string,
  vulnType: '',
  affectedComponent: '',
  affectedVersionRange: '',
  investigateDeadline: '' as string,
  fixDeadline: '' as string,
  applyYear: undefined as number | undefined,
  batchLabel: '',
  status: 'ACTIVE',
  investigateScope: '',
  remediationReq: '',
  referenceUrl: '',
})
const form = reactive(emptyForm())

const detailDlg = ref(false)
const detailItem = ref<RegulatoryVuln | null>(null)
const hits = ref<RegulatoryHit[]>([])
const hitsLoading = ref(false)
const hitsTotal = ref(0)
const hitsPage = ref(0)
const hitsSize = 20
const hitDlg = ref(false)
const hitSaving = ref(false)
const hitVulnId = ref('')
const importVisible = ref(false)
const importing = ref(false)
const importResult = ref<ExcelImportResult | null>(null)
const extractVisible = ref(false)
const extracting = ref(false)
const extractText = ref('')
const extractFile = ref<File | null>(null)
const extractSuggestion = ref<AiSuggestion<NoticeExtractResult> | null>(null)
const extractDrafts = ref<(ReturnType<typeof emptyForm> & { selected: boolean })[]>([])
const extractImporting = ref(false)
const extractImportResult = ref<ExcelImportResult | null>(null)
const extractEditVisible = ref(false)
const extractEditIndex = ref(-1)
const extractEdit = reactive(emptyForm())
const extractSelectedCount = computed(() => extractDrafts.value.filter((d) => d.selected).length)

async function loadOptions() {
  try {
    const { data } = await getRegulatoryOptions()
    options.agencies = data.agencies || []
    options.sourceTypes = data.sourceTypes || []
    options.severities = data.severities || []
    options.statuses = data.statuses || []
  } catch {
    // options are optional for first paint
  }
}

async function load() {
  loading.value = true
  try {
    const { data } = await listRegulatoryVulns({
      page: page.value,
      size: size.value,
      keyword: filters.keyword || undefined,
      agency: filters.agency || undefined,
      sourceType: filters.sourceType || undefined,
      severity: filters.severity || undefined,
      status: filters.status || undefined,
      applyYear: filters.applyYear,
      issuedFrom: filters.issuedRange?.[0],
      issuedTo: filters.issuedRange?.[1],
    })
    rows.value = data.content
    total.value = data.totalElements
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function dispositionLabel(code?: string) {
  if (!code) return '-'
  const map: Record<string, string> = {
    PENDING: '未处置',
    IN_PROGRESS: '处置中',
    FIXED: '已修复',
    CLOSED: '已关闭',
    FALSE_POSITIVE: '误报标记',
    ACCEPTED: '风险接受标记',
  }
  return map[code] || code
}

function search() {
  page.value = 0
  load()
}

function reset() {
  filters.keyword = ''
  filters.agency = ''
  filters.sourceType = ''
  filters.severity = ''
  filters.status = 'ACTIVE'
  filters.applyYear = undefined
  filters.issuedRange = null
  search()
}

function assignForm(src?: RegulatoryVuln) {
  const blank = emptyForm()
  Object.assign(form, blank)
  if (!src) return
  form.regNo = src.regNo || ''
  form.title = src.title || ''
  form.agency = src.agency || 'PBOC'
  form.sourceType = src.sourceType || 'NOTICE'
  form.docNo = src.docNo || ''
  form.noticeName = src.noticeName || ''
  form.issuedAt = src.issuedAt || ''
  form.cveId = src.cveId || ''
  form.cnvdId = src.cnvdId || ''
  form.cnnvdId = src.cnnvdId || ''
  form.vendorVulnId = src.vendorVulnId || ''
  form.severity = src.severity || ''
  form.vulnType = src.vulnType || ''
  form.affectedComponent = src.affectedComponent || ''
  form.affectedVersionRange = src.affectedVersionRange || ''
  form.investigateDeadline = src.investigateDeadline || ''
  form.fixDeadline = src.fixDeadline || ''
  form.applyYear = src.applyYear
  form.batchLabel = src.batchLabel || ''
  form.status = src.status || 'ACTIVE'
  form.investigateScope = src.investigateScope || ''
  form.remediationReq = src.remediationReq || ''
  form.referenceUrl = src.referenceUrl || ''
}

function formBody() {
  return {
    ...form,
    issuedAt: form.issuedAt || null,
    investigateDeadline: form.investigateDeadline || null,
    fixDeadline: form.fixDeadline || null,
    severity: form.severity || null,
    applyYear: form.applyYear ?? null,
  }
}

function openCreate() {
  editingId.value = null
  assignForm()
  formDlg.value = true
}

function openImport() {
  importResult.value = null
  importVisible.value = true
}

function openExtract() {
  extractText.value = ''
  extractFile.value = null
  extractSuggestion.value = null
  extractDrafts.value = []
  extractImportResult.value = null
  extractVisible.value = true
}

function onExtractFile(file: UploadFile) {
  extractFile.value = file.raw || null
}

function clearExtractFile() {
  extractFile.value = null
}

async function runExtract() {
  if (!extractFile.value && !extractText.value.trim()) {
    ElMessage.warning('请上传文件或粘贴正文')
    return
  }
  extracting.value = true
  try {
    const { data } = await extractRegulatoryNotice(extractFile.value, extractText.value)
    extractSuggestion.value = data
    extractImportResult.value = null
    extractDrafts.value = toExtractDrafts(data.result)
    ElMessage.success(extractDrafts.value.length ? `已提取 ${extractDrafts.value.length} 条，请核对后入库` : '未提取到漏洞条目')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    extracting.value = false
  }
}

function toExtractDrafts(result?: NoticeExtractResult | null) {
  if (!result) return []
  const raw = result.items && result.items.length
    ? result.items
    : result.title || result.cveId || result.regNo
      ? [result]
      : []
  return raw.map((r) => ({
    ...emptyForm(),
    ...draftFromExtract(r, result),
    selected: true,
  }))
}

function draftFromExtract(r: NoticeExtractResult, shared?: NoticeExtractResult) {
  return {
    regNo: r.regNo || '',
    title: r.title || '',
    agency: r.agency || shared?.agency || 'OTHER',
    sourceType: r.sourceType || shared?.sourceType || 'NOTICE',
    docNo: r.docNo || shared?.docNo || '',
    noticeName: r.noticeName || shared?.noticeName || '',
    issuedAt: r.issuedAt || shared?.issuedAt || '',
    cveId: r.cveId || '',
    cnvdId: r.cnvdId || '',
    cnnvdId: r.cnnvdId || '',
    vendorVulnId: r.vendorVulnId || '',
    severity: r.severity || '',
    vulnType: r.vulnType || '',
    affectedComponent: r.affectedComponent || '',
    affectedVersionRange: r.affectedVersionRange || '',
    investigateDeadline: r.investigateDeadline || '',
    fixDeadline: r.fixDeadline || '',
    applyYear: r.applyYear ?? shared?.applyYear ?? undefined,
    batchLabel: r.batchLabel || shared?.batchLabel || '',
    investigateScope: r.investigateScope || shared?.investigateScope || '',
    remediationReq: r.remediationReq || '',
    referenceUrl: r.referenceUrl || '',
  }
}

function toggleExtractSelect(on: boolean) {
  extractDrafts.value.forEach((d) => {
    d.selected = on
  })
}

function agencyLabel(code?: string) {
  return options.agencies.find((o) => o.value === code)?.label || code || '-'
}
function sourceLabel(code?: string) {
  return options.sourceTypes.find((o) => o.value === code)?.label || code || '-'
}
function severityLabel(code?: string) {
  return options.severities.find((o) => o.value === code)?.label || code || '-'
}

function openExtractEdit(index: number) {
  const row = extractDrafts.value[index]
  if (!row) return
  extractEditIndex.value = index
  Object.assign(extractEdit, emptyForm(), row)
  extractEditVisible.value = true
}

function saveExtractEdit() {
  if (!extractEdit.regNo.trim() || !extractEdit.title.trim()) {
    ElMessage.warning('请填写监管编号和标题')
    return
  }
  const i = extractEditIndex.value
  if (i < 0 || !extractDrafts.value[i]) return
  const selected = extractDrafts.value[i].selected
  Object.assign(extractDrafts.value[i], { ...extractEdit, selected })
  extractEditVisible.value = false
}

function draftBody(row: ReturnType<typeof emptyForm> & { selected?: boolean }) {
  const { selected: _selected, ...rest } = row
  return {
    ...rest,
    issuedAt: rest.issuedAt || null,
    investigateDeadline: rest.investigateDeadline || null,
    fixDeadline: rest.fixDeadline || null,
    severity: rest.severity || null,
    applyYear: rest.applyYear ?? null,
  }
}

async function importExtracted() {
  const selected = extractDrafts.value.filter((d) => d.selected)
  if (!selected.length) {
    ElMessage.warning('请先勾选要入库的条目')
    return
  }
  const missing = selected.find((d) => !d.regNo.trim() || !d.title.trim())
  if (missing) {
    ElMessage.warning('所选条目都需要监管编号和标题，请先修改')
    return
  }
  extractImporting.value = true
  extractImportResult.value = null
  try {
    const { data } = await createRegulatoryVulnsBatch(selected.map((d) => draftBody(d)))
    extractImportResult.value = data
    if (data.success > 0) {
      ElMessage.success(`已入库 ${data.success} 条`)
      await load()
    } else if (data.skipped > 0 && data.failed === 0) {
      ElMessage.info(`全部跳过（编号已存在）${data.skipped} 条`)
    } else {
      ElMessage.warning('入库完成，请查看失败明细')
    }
    if (data.success > 0 && data.failed === 0) {
      extractVisible.value = false
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    extractImporting.value = false
  }
}

async function onDownloadTemplate() {
  try {
    await downloadRegulatoryImportTemplate()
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
    const { data } = await importRegulatoryVulnsExcel(raw)
    importResult.value = data
    if (data.success > 0) {
      ElMessage.success(`成功导入 ${data.success} 条`)
      await load()
    } else if (data.failed === 0 && data.skipped > 0) {
      ElMessage.info(`全部跳过（编号已存在）${data.skipped} 条`)
    } else {
      ElMessage.warning('导入完成，请查看失败明细')
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importing.value = false
  }
}

function openEdit(row: RegulatoryVuln) {
  editingId.value = row.id
  assignForm(row)
  formDlg.value = true
}

async function submitForm() {
  if (!form.regNo.trim() || !form.title.trim()) {
    ElMessage.warning('请填写监管编号和标题')
    return
  }
  saving.value = true
  try {
    if (editingId.value) {
      await updateRegulatoryVuln(editingId.value, formBody())
      ElMessage.success('已保存并重新匹配')
    } else {
      await createRegulatoryVuln(formBody())
      ElMessage.success('已创建并自动匹配')
    }
    formDlg.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function onDelete(row: RegulatoryVuln) {
  await ElMessageBox.confirm(`删除监管漏洞「${row.regNo}」及其命中关系，不可恢复。确认？`, '删除', { type: 'error' })
  await deleteRegulatoryVuln(row.id)
  ElMessage.success('已删除')
  await load()
}

async function openDetail(row: RegulatoryVuln) {
  detailItem.value = row
  hitsPage.value = 0
  detailDlg.value = true
  await loadHits()
}

async function loadHits() {
  if (!detailItem.value) return
  hitsLoading.value = true
  try {
    const { data } = await listRegulatoryHits(detailItem.value.id, hitsPage.value, hitsSize)
    hits.value = data.content
    hitsTotal.value = data.totalElements
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    hitsLoading.value = false
  }
}

async function onMatch() {
  if (!detailItem.value) return
  try {
    const { data } = await matchRegulatoryVuln(detailItem.value.id)
    ElMessage.success(`匹配完成：新增 ${data.added}，移除 ${data.removed ?? 0}`)
    await loadHits()
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function openAddHit() {
  hitVulnId.value = ''
  hitDlg.value = true
}

async function submitHit() {
  const id = Number(hitVulnId.value)
  if (!detailItem.value || !Number.isFinite(id) || id <= 0) {
    ElMessage.warning('请输入有效漏洞 ID')
    return
  }
  hitSaving.value = true
  try {
    await addRegulatoryHit(detailItem.value.id, id)
    ElMessage.success('已关联')
    hitDlg.value = false
    await loadHits()
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    hitSaving.value = false
  }
}

async function onRemoveHit(row: RegulatoryHit) {
  if (!detailItem.value) return
  await ElMessageBox.confirm(`解除与漏洞「${row.vulnTitle || row.vulnerabilityId}」的关联？`, '解除', { type: 'warning' })
  await removeRegulatoryHit(detailItem.value.id, row.vulnerabilityId)
  ElMessage.success('已解除')
  await loadHits()
  await load()
}

async function openFromQuery() {
  const raw = route.query.id
  const id = Number(Array.isArray(raw) ? raw[0] : raw)
  if (!Number.isFinite(id) || id <= 0) return
  try {
    const { data } = await getRegulatoryVuln(id)
    await openDetail(data)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(async () => {
  await loadOptions()
  await load()
  await openFromQuery()
})

watch(() => route.query.id, () => {
  void openFromQuery()
})
</script>

<style scoped>
.filter-form {
  margin: 0;
}
.filter-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  column-gap: 16px;
  row-gap: 4px;
  align-items: start;
}
.filter-grid :deep(.el-form-item) {
  margin-bottom: 12px;
  margin-right: 0;
  width: 100%;
}
.filter-grid :deep(.el-form-item__content) {
  min-width: 0;
  flex: 1;
}
.filter-grid :deep(.el-input),
.filter-grid :deep(.filter-ctl),
.filter-grid :deep(.el-date-editor),
.filter-grid :deep(.el-input-number) {
  width: 100% !important;
}
.filter-actions {
  justify-self: end;
}
.filter-actions :deep(.el-form-item__content) {
  justify-content: flex-end;
  flex-wrap: nowrap;
  gap: 0;
}
@media (max-width: 1100px) {
  .filter-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .filter-actions {
    grid-column: 1 / -1;
    justify-self: end;
  }
}
@media (max-width: 640px) {
  .filter-grid {
    grid-template-columns: 1fr;
  }
}
.pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.title-with-help {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.title-with-help h1 {
  margin: 0;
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
.help-pop p {
  margin: 0 0 8px;
  font-size: 13px;
  line-height: 1.55;
  color: var(--el-text-color-regular);
}
.help-pop p:last-child {
  margin-bottom: 0;
}
.help-title {
  font-weight: 600;
  color: var(--el-text-color-primary) !important;
}
.help-note {
  color: var(--el-text-color-secondary) !important;
  font-size: 12px !important;
}
.detail-desc {
  margin-bottom: 16px;
}
.hits-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin: 8px 0 10px;
}
.hits-toolbar h3 {
  margin: 0;
  font-size: 14px;
}
.drawer-body {
  padding-bottom: 16px;
}
.import-tip {
  margin: 0 0 12px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
  line-height: 1.5;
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
.import-errors {
  margin: 8px 0 0;
  padding-left: 18px;
  color: var(--el-color-danger);
}
.extract-preview {
  margin-top: 8px;
}
.extract-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  font-size: 13px;
}
</style>
