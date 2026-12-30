<template>
  <div class="page">
    <div class="page-topbar detail-topbar">
      <div class="detail-topbar-left">
        <el-button class="back-btn" text @click="$router.push('/vulnerabilities')">
          <span class="back-arrow">←</span> 返回列表
        </el-button>
        <div class="detail-title-block">
          <div class="detail-title-row">
            <h1>漏洞详情</h1>
            <span class="detail-id">#{{ id }}</span>
            <template v-if="item">
              <el-tag :type="severityTagType(item.severityLevel)" size="small" effect="dark">
                {{ severityLabel(item.severityLevel) }}
              </el-tag>
              <HandlerProcessPopover
                :logs="activeWorkOrder?.handlerLogs"
                :current-handler-name="activeWorkOrder?.currentHandlerName || activeWorkOrder?.assigneeName"
                :process-handlers="activeWorkOrder?.processHandlers"
              >
                <el-tag type="info" size="small" effect="plain">
                  {{ statusLabel(item.dispositionStatus) }}
                </el-tag>
              </HandlerProcessPopover>
              <el-tag v-if="item.falsePositiveMark" type="warning" size="small">误报</el-tag>
              <el-tag v-if="item.riskAcceptedMark" type="warning" size="small" effect="plain">风险接受</el-tag>
              <el-tag v-if="item.inBaseline" type="success" size="small" effect="plain">基线</el-tag>
              <el-tag v-if="item.whitelisted" :type="item.whitelistExpiresAt ? 'warning' : 'info'" size="small" effect="plain">
                {{ whitelistTag(item) }}
              </el-tag>
              <template v-if="whitelistFiles.length">
                <el-button
                  v-for="file in whitelistFiles"
                  :key="file.id"
                  link
                  type="primary"
                  @click="downloadProof(file)"
                >{{ file.fileName }}</el-button>
              </template>
              <el-tag v-if="item.regulatory" type="danger" size="small" effect="plain">监管漏洞</el-tag>
            </template>
          </div>
        </div>
      </div>
      <div class="toolbar-actions" v-if="item">
        <el-button
          v-if="can('vuln.detail.edit') || can('vuln.list.edit') || can('vuln.list.create')"
          @click="openEdit"
        >修改信息</el-button>
        <el-button
          v-if="activeWorkOrder && canHandleWorkOrder"
          type="primary"
          @click="$router.push(`/work-orders/${activeWorkOrder.id}`)"
        >工单办理</el-button>
        <template v-if="canChangeStatus">
        <el-button
          v-if="item.dispositionStatus === 'PENDING'"
          type="primary"
          @click="confirmDisposition({ dispositionStatus: 'IN_PROGRESS' }, '发起整改')"
        >发起整改</el-button>
        <el-button
          v-if="item.dispositionStatus === 'IN_PROGRESS'"
          type="primary"
          @click="confirmDisposition({ dispositionStatus: 'FIXED' }, '推进为已修复')"
        >推进（已修复）</el-button>
        <el-button
          v-if="item.dispositionStatus === 'FIXED'"
          type="success"
          @click="confirmDisposition({ dispositionStatus: 'CLOSED' }, '关闭漏洞')"
        >关闭</el-button>
        <el-button
          v-if="!item.falsePositiveMark"
          @click="confirmDisposition({ dispositionStatus: 'FALSE_POSITIVE', markFalsePositive: true }, '标记误报', 'warning')"
        >标误报</el-button>
        <el-button
          v-if="!item.riskAcceptedMark"
          @click="confirmDisposition({ dispositionStatus: 'ACCEPTED', markRiskAccepted: true }, '风险接受', 'warning')"
        >风险接受</el-button>
        <el-button
          v-if="canAny('vuln.detail.baseline', 'vuln.list.baseline', 'vuln.baseline.manage') && !item.inBaseline"
          @click="openBaselineDlg"
        >加入基线</el-button>
        <el-button
          v-if="canAny('vuln.detail.whitelist', 'vuln.list.whitelist', 'vuln.whitelist.manage') && !item.whitelisted"
          @click="openWhitelistDlg"
        >加白</el-button>
        <el-button
          v-if="canForceStatus && item.dispositionStatus !== 'CLOSED'"
          type="danger"
          plain
          @click="confirmDisposition({ dispositionStatus: 'CLOSED', forceClose: true }, '强制关闭', 'error')"
        >强制关闭</el-button>
        </template>
        <el-button
          v-if="can('vuln.detail.delete') || can('vuln.list.delete')"
          type="danger"
          plain
          @click="onDeleteVuln"
        >删除</el-button>
      </div>
    </div>

    <div class="page-body">
    <el-card v-loading="loading" shadow="never" class="detail-card proto-card">
      <el-empty
        v-if="!loading && !item"
        description="漏洞不存在，或当前账号无权查看"
      />
      <div v-else-if="item" class="detail-tabs-wrap">
      <el-popover placement="bottom-end" trigger="hover" :width="440" :show-after="120">
        <template #reference>
          <button type="button" class="vpt-badge" :class="item.vptLevel ? `is-${item.vptLevel}` : 'is-none'">
            <span class="vpt-badge-kicker">处置优先级</span>
            <span class="vpt-badge-level">{{ item.vptLevel || '未计算' }}</span>
            <span v-if="item.vptScore != null" class="vpt-badge-score">{{ item.vptScore }}</span>
            <span v-if="item.slaDueAt" class="vpt-badge-due">{{ item.slaDueAt }}</span>
          </button>
        </template>
        <div class="vpt-pop">
          <div class="vpt-pop-title">得分明细</div>
          <table v-if="item.vptFactors?.length" class="vpt-pop-table">
            <thead>
              <tr><th>因子</th><th>取值</th><th>分值</th></tr>
            </thead>
            <tbody>
              <tr v-for="factor in item.vptFactors" :key="factor.code">
                <td>{{ factor.label }}</td>
                <td>{{ factor.input }}</td>
                <td>{{ factor.points }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="vpt-pop-empty">还没有得分明细</p>
          <div class="vpt-pop-foot">
            <span v-if="item.vptCalculatedAt">计算于 {{ formatDateTime(item.vptCalculatedAt) }}</span>
            <span v-if="item.slaDueAt">时限 {{ item.slaDueAt }}</span>
            <el-button link type="primary" :loading="vptSaving" @click="recalcThis">重新计算</el-button>
          </div>
        </div>
      </el-popover>
      <el-tabs v-model="activeTab" class="detail-tabs">
        <el-tab-pane label="基本信息" name="basic">
          <el-descriptions :column="2" border class="detail-basic-desc" label-width="132px">
            <el-descriptions-item label="标题" :span="2">{{ item.title }}</el-descriptions-item>
            <el-descriptions-item label="严重级别">
              <el-tag :type="severityTagType(item.severityLevel)">
                {{ severityLabel(item.severityLevel) }}
              </el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="处置时限">
              <el-tag v-if="item.slaOnHold" type="warning" size="small">挂起</el-tag>
              <template v-else-if="item.slaDueOriginal && item.slaDueOriginal !== item.slaDueAt">
                <span>原 {{ item.slaDueOriginal }}</span>
                <el-tag type="warning" size="small" style="margin-left: 6px">因挂起顺延至 {{ item.slaDueAt }}</el-tag>
              </template>
              <el-tag v-else-if="item.slaDueAt && isSlaOverdue(item)" type="danger" size="small">{{ item.slaDueAt }}</el-tag>
              <span v-else>{{ item.slaDueAt || '未计算' }}</span>
            </el-descriptions-item>
            <el-descriptions-item label="处置状态">
              <div class="status-cell">
                <HandlerProcessPopover
                  :logs="activeWorkOrder?.handlerLogs"
                  :current-handler-name="activeWorkOrder?.currentHandlerName || activeWorkOrder?.assigneeName"
                  :process-handlers="activeWorkOrder?.processHandlers"
                >
                  <el-tag type="info">{{ statusLabel(item.dispositionStatus) }}</el-tag>
                </HandlerProcessPopover>
                <el-tag v-if="item.falsePositiveMark" type="warning" size="small">误报标记</el-tag>
                <el-tag v-if="item.riskAcceptedMark" type="warning" size="small" effect="plain">风险接受标记</el-tag>
              </div>
            </el-descriptions-item>
            <el-descriptions-item label="CVSS 评分">
              {{ item.cvssScore != null ? item.cvssScore : '-' }}
            </el-descriptions-item>
            <el-descriptions-item label="CWE">{{ item.cweId || '-' }}</el-descriptions-item>
            <el-descriptions-item label="CVE">{{ item.cveId || '-' }}</el-descriptions-item>
            <el-descriptions-item label="漏洞编号">{{ item.vulnNo || item.id }}</el-descriptions-item>
            <el-descriptions-item label="监管漏洞" :span="2">
              <template v-if="regulatoryHits.length">
                <div class="reg-hits">
                  <el-tag
                    v-for="h in regulatoryHits"
                    :key="h.id"
                    type="danger"
                    effect="plain"
                    class="reg-hit-tag"
                    @click="$router.push(`/vulnerabilities/regulatory?id=${h.regulatoryId}`)"
                  >
                    {{ h.regNo }} · {{ h.agencyLabel || h.agency }}
                    <template v-if="h.fixDeadline"> · 修复截止 {{ h.fixDeadline }}</template>
                  </el-tag>
                </div>
              </template>
              <span v-else-if="item.regulatory">是</span>
              <span v-else>-</span>
            </el-descriptions-item>
            <el-descriptions-item label="标签" :span="2">
              <template v-if="item.tags?.length">
                <el-tag
                  v-for="t in item.tags"
                  :key="t.id"
                  size="small"
                  effect="plain"
                  class="custom-tag"
                  :style="tagChipStyle(t.color)"
                >{{ t.name }}</el-tag>
              </template>
              <span v-else>-</span>
            </el-descriptions-item>
            <el-descriptions-item label="漏洞类型">{{ item.vulnType || '-' }}</el-descriptions-item>
            <el-descriptions-item label="受影响组件">
              {{ item.componentName || item.affectedComponent || '-' }}
            </el-descriptions-item>
            <el-descriptions-item label="发现位置" :span="2">{{ item.location || '-' }}</el-descriptions-item>
            <el-descriptions-item v-if="!isScaVuln" label="协议 / 方法 / 端口">
              {{ [item.protocol, item.requestMethod, item.port != null ? String(item.port) : null].filter(Boolean).join(' / ') || '-' }}
            </el-descriptions-item>
            <el-descriptions-item label="指纹">{{ item.fingerprint || '-' }}</el-descriptions-item>
            <el-descriptions-item label="工具实例">{{ item.toolInstanceId || '-' }}</el-descriptions-item>
            <el-descriptions-item label="外部 ID">{{ item.externalId || '-' }}</el-descriptions-item>
            <el-descriptions-item label="项目资产">{{ assetLabel(item.projectAssetId, 'project') }}</el-descriptions-item>
            <el-descriptions-item label="应用系统">{{ assetLabel(item.appSystemId, 'system') }}</el-descriptions-item>
            <el-descriptions-item label="系统模块">{{ assetLabel(item.appSubsystemId, 'subsystem') }}</el-descriptions-item>
            <el-descriptions-item label="发现时间">{{ formatDateTime(item.discoveredAt, '-') }}</el-descriptions-item>
            <el-descriptions-item label="创建时间">{{ formatDateTime(item.createdAt, '-') }}</el-descriptions-item>
            <el-descriptions-item label="更新时间">{{ formatDateTime(item.updatedAt, '-') }}</el-descriptions-item>
            <el-descriptions-item label="关闭时间">{{ formatDateTime(item.closedAt, '-') }}</el-descriptions-item>
          </el-descriptions>

          <el-collapse v-if="isScaVuln" v-model="scaCollapse" class="sca-collapse">
            <el-collapse-item name="sca" title="开源组件信息">
              <h4 class="sca-block-title">标识</h4>
              <el-descriptions :column="2" border class="detail-basic-desc" label-width="132px">
                <el-descriptions-item label="CVE">{{ item.cveId || '-' }}</el-descriptions-item>
                <el-descriptions-item label="GHSA">{{ item.ghsaId || '-' }}</el-descriptions-item>
                <el-descriptions-item label="OSV">{{ item.osvId || '-' }}</el-descriptions-item>
                <el-descriptions-item label="披露时间">{{ formatDateTime(item.publishedAt, '-') }}</el-descriptions-item>
                <el-descriptions-item label="情报状态" :span="2">
                  <el-tag v-if="item.vulnIntelStatus" type="warning" effect="plain">
                    {{ intelStatusLabel(item.vulnIntelStatus) }}
                  </el-tag>
                  <span v-else>-</span>
                </el-descriptions-item>
              </el-descriptions>

              <h4 class="sca-block-title">定位</h4>
              <el-descriptions :column="2" border class="detail-basic-desc" label-width="132px">
                <el-descriptions-item label="组件名称" :span="2">
                  {{ item.componentName || item.affectedComponent || '-' }}
                </el-descriptions-item>
                <el-descriptions-item label="受影响版本范围" :span="2">
                  {{ item.affectedVersionRange || '-' }}
                </el-descriptions-item>
                <el-descriptions-item label="修复版本">{{ item.fixedVersion || '-' }}</el-descriptions-item>
                <el-descriptions-item label="依赖层级">
                  <el-tag v-if="item.dependencyScope" size="small">
                    {{ dependencyScopeLabel(item.dependencyScope) }}
                  </el-tag>
                  <span v-else>-</span>
                </el-descriptions-item>
                <el-descriptions-item label="CPE" :span="2">
                  <span class="mono wrap">{{ item.cpe || '-' }}</span>
                </el-descriptions-item>
              </el-descriptions>

              <h4 class="sca-block-title">技术补充</h4>
              <el-descriptions :column="2" border class="detail-basic-desc" label-width="132px">
                <el-descriptions-item label="攻击向量">
                  {{ attackVectorLabel(item.attackVector) }}
                </el-descriptions-item>
                <el-descriptions-item label="CWE">{{ item.cweId || '-' }}</el-descriptions-item>
              </el-descriptions>

            </el-collapse-item>
          </el-collapse>

          <template v-if="catalogDisplayFields.length || leftoverCustomFields.length">
            <h3 class="section-title">来源扩展字段</h3>
            <el-descriptions :column="2" border class="detail-basic-desc" label-width="132px">
              <el-descriptions-item
                v-for="row in catalogDisplayFields"
                :key="row.fieldKey"
                :label="row.label"
                :span="row.span2 ? 2 : 1"
              >
                <a
                  v-if="row.isUrl && isHttp(row.display)"
                  :href="row.display"
                  target="_blank"
                  rel="noopener noreferrer"
                >{{ row.display }}</a>
                <span v-else-if="row.span2" class="text-block pre" style="margin:0">{{ row.display }}</span>
                <span v-else>{{ row.display }}</span>
              </el-descriptions-item>
              <el-descriptions-item
                v-for="[key, val] in leftoverCustomFields"
                :key="key"
                :label="key"
                :span="2"
              >
                <span class="mono wrap">{{ formatCustomValue(val) }}</span>
              </el-descriptions-item>
            </el-descriptions>
          </template>

          <h3 class="section-title">CVSS 向量</h3>
          <div class="text-block mono">{{ item.cvssVector || '-' }}</div>

          <h3 class="section-title">漏洞描述</h3>
          <div class="text-block pre">{{ item.description || '-' }}</div>

          <h3 class="section-title">影响分析</h3>
          <div class="text-block pre">{{ item.impact || '-' }}</div>

          <h3 class="section-title">复现 / 证据</h3>
          <div class="text-block pre">{{ item.evidence || '-' }}</div>

          <h3 class="section-title">修复建议</h3>
          <div class="text-block pre">{{ item.remediation || '-' }}</div>

          <h3 class="section-title">参考链接</h3>
          <div class="text-block">
            <template v-if="referenceLinks.length">
              <div v-for="(link, idx) in referenceLinks" :key="idx" class="ref-line">
                <a v-if="isHttp(link)" :href="link" target="_blank" rel="noopener noreferrer">{{ link }}</a>
                <span v-else>{{ link }}</span>
              </div>
            </template>
            <span v-else>-</span>
          </div>
        </el-tab-pane>

        <el-tab-pane v-if="aiEnabled" label="AI解读" name="ai">
          <el-alert
            type="warning"
            show-icon
            :closable="false"
            title="采纳后仅更新描述、影响与修复建议，不改变处置状态。"
            style="margin-bottom: 12px"
          />
          <div class="tab-toolbar ai-toolbar">
            <el-tag v-if="aiSuggestion?.model" size="small" effect="plain">{{ aiSuggestion.model }}</el-tag>
            <el-tag v-if="aiSuggestion?.status === 'ACCEPTED'" type="success" size="small">已采纳</el-tag>
            <el-button type="primary" :loading="aiLoading" @click="runInterpret">生成解读</el-button>
          </div>
          <el-empty v-if="!aiLoading && !aiSuggestion?.result" description="尚未生成解读" />
          <div v-else-if="aiSuggestion?.result" class="ai-result">
            <h3 class="section-title">概述</h3>
            <div class="text-block pre">{{ aiSuggestion.result.summary || '-' }}</div>
            <h3 class="section-title">影响</h3>
            <div class="text-block pre">{{ aiSuggestion.result.risk || '-' }}</div>
            <h3 class="section-title">修复建议</h3>
            <div class="text-block pre">{{ aiSuggestion.result.howToFix || '-' }}</div>
            <h3 class="section-title">误报判断</h3>
            <div class="text-block pre">{{ aiSuggestion.result.falsePositiveHint || '-' }}</div>
            <h3 class="section-title">整改清单</h3>
            <div class="text-block pre">{{ aiSuggestion.result.remediationDraft || '-' }}</div>
            <div v-if="canEditAi && aiSuggestion.status === 'PENDING'" class="ai-accept">
              <el-checkbox v-model="aiApply.remediation">写入修复建议</el-checkbox>
              <el-checkbox v-model="aiApply.description">以概述覆盖漏洞描述</el-checkbox>
              <el-checkbox v-model="aiApply.impact">以影响覆盖影响分析</el-checkbox>
              <el-button type="primary" :loading="aiAccepting" @click="acceptAi">采纳并写入</el-button>
            </div>
          </div>
        </el-tab-pane>

        <el-tab-pane label="处置流程与过程" name="flow">
          <div class="tab-toolbar">
            <el-button link type="primary" :loading="flowLoading" @click="loadFlow">刷新</el-button>
          </div>
          <div v-loading="flowLoading">
            <div v-if="activeWorkOrder" class="wo-card">
              <div class="wo-card-main">
                <div class="wo-card-title">
                  工单 {{ activeWorkOrder.ticketNo }}
                  <el-tag size="small" effect="plain">{{ activeWorkOrder.currentStageName || activeWorkOrder.currentStageCode }}</el-tag>
                </div>
                <div class="wo-card-meta">
                  当前处理人：{{ activeWorkOrder.currentHandlerName || activeWorkOrder.assigneeName || '-' }}
                  <span v-if="activeWorkOrder.pendingApprovalId"> · 待审批</span>
                </div>
              </div>
              <el-button type="primary" @click="$router.push(`/work-orders/${activeWorkOrder.id}`)">办理</el-button>
            </div>
            <div class="flow-meta" v-if="workflow">
              <span>流程：{{ workflow.workflowName || '未配置' }}</span>
              <span v-if="workflow.versionNo != null">版本 v{{ workflow.versionNo }}</span>
              <span>当前阶段：{{ currentStageName }}</span>
            </div>
            <el-steps
              v-if="mainStages.length"
              :active="activeStep"
              finish-status="success"
              align-center
              class="flow-steps"
            >
              <el-step
                v-for="s in mainStages"
                :key="s.code"
                :title="s.name"
                :description="s.current ? '当前' : (s.reached ? '已完成' : '未到达')"
              />
            </el-steps>
            <div v-if="item.falsePositiveMark || item.riskAcceptedMark" class="mark-row">
              <el-tag v-if="item.falsePositiveMark" type="warning">已标记误报（处置状态为已关闭）</el-tag>
              <el-tag v-if="item.riskAcceptedMark" type="warning" effect="plain">已标记风险接受（处置状态为已关闭）</el-tag>
            </div>

            <h4 class="sub-title">处置过程记录</h4>
            <el-empty v-if="!history.length" description="暂无记录" :image-size="64" />
            <el-timeline v-else>
              <el-timeline-item
                v-for="h in history"
                :key="h.id"
                :timestamp="formatDateTime(h.createdAt)"
                placement="top"
                :type="historyType(h)"
              >
                <div class="log-item">
                  <div class="log-item-main">
                    <span class="log-item-title">{{ h.actionTitle }}</span>
                    <el-tag size="small" effect="plain">
                      {{ statusLabel(h.fromStatus || '') }} → {{ statusLabel(h.toStatus) }}
                    </el-tag>
                    <el-tag v-if="h.falsePositiveMark" size="small" type="warning">误报</el-tag>
                    <el-tag v-if="h.riskAcceptedMark" size="small" type="warning" effect="plain">风险接受</el-tag>
                  </div>
                  <div class="log-item-meta">
                    <span>操作人：{{ h.operatorUsername || '-' }}</span>
                    <span v-if="h.workflowStageCode">流程阶段：{{ stageName(h.workflowStageCode) }}</span>
                  </div>
                  <div v-if="h.remark" class="log-item-detail">备注：{{ h.remark }}</div>
                </div>
              </el-timeline-item>
            </el-timeline>
          </div>
        </el-tab-pane>
      </el-tabs>
      </div>
    </el-card>

    <el-card v-if="item" shadow="never" class="log-card proto-card">
      <div class="log-header">
        <h3 class="log-title">操作审计</h3>
        <el-button link type="primary" :loading="logsLoading" @click="loadLogs">刷新</el-button>
      </div>
      <el-empty v-if="!logsLoading && !logs.length" description="暂无记录" />
      <el-timeline v-else v-loading="logsLoading">
        <el-timeline-item
          v-for="log in logs"
          :key="log.id"
          :timestamp="formatDateTime(log.createdAt)"
          placement="top"
          :type="timelineType(log)"
        >
          <div class="log-item">
            <div class="log-item-main">
              <span class="log-item-title">{{ log.title }}</span>
              <el-tag size="small" effect="plain" :type="log.success ? 'success' : 'danger'">
                {{ log.success ? '成功' : '失败' }}
              </el-tag>
            </div>
            <div class="log-item-meta">
              <span>操作人：{{ log.operatorUsername || '-' }}</span>
              <span v-if="log.clientIp">IP：{{ log.clientIp }}</span>
            </div>
            <div v-if="log.detail" class="log-item-detail">{{ formatLogDetail(log.detail) }}</div>
          </div>
        </el-timeline-item>
      </el-timeline>
    </el-card>
    </div>

    <VulnEditDialog v-model:visible="editVisible" :vuln-id="editId" @saved="onEdited" />

    <el-dialog v-model="baselineDlg" title="加入基线" width="460px" destroy-on-close>
      <el-form label-width="100px">
        <el-form-item label="基线" required>
          <el-select v-model="baselineForm.baselineId" filterable placeholder="选择生效中基线" style="width: 100%">
            <el-option
              v-for="b in baselineOptions"
              :key="b.id"
              :label="`${b.name} (#${b.id})`"
              :value="b.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="计划修复日">
          <el-date-picker v-model="baselineForm.planFixAt" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="计划说明">
          <el-input v-model="baselineForm.planNote" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="baselineDlg = false">取消</el-button>
        <el-button type="primary" :loading="baselineSaving" @click="submitBaseline">确认</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="whitelistDlg" title="漏洞加白" width="520px" destroy-on-close>
      <el-form label-width="100px">
        <el-form-item v-if="item" label="漏洞概要">
          <div class="vuln-preview">
            <div><strong>#{{ item.id }}</strong> {{ item.title || '-' }}</div>
            <div class="vuln-preview-meta">
              级别 {{ severityLabel(item.severityLevel) }}
              · {{ statusLabel(item.dispositionStatus) }}
              <template v-if="item.vendorVulnId"> · {{ item.vendorVulnId }}</template>
              <template v-if="item.cveId"> · {{ item.cveId }}</template>
            </div>
            <div v-if="item.location" class="vuln-preview-meta">位置：{{ item.location }}</div>
          </div>
        </el-form-item>
        <el-form-item label="到期时间">
          <el-date-picker
            v-model="whitelistForm.expiresAt"
            type="datetime"
            value-format="YYYY-MM-DD HH:mm:ss"
            placeholder="留空=永久（需权限）"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item label="原因" required>
          <el-input v-model="whitelistForm.reason" type="textarea" :rows="3" />
        </el-form-item>
        <el-form-item label="证明材料">
          <input type="file" multiple @change="onWhitelistFiles" />
          <p class="field-hint">可不传。单个不超过 20MB。</p>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="whitelistDlg = false">取消</el-button>
        <el-button type="primary" :loading="whitelistSaving" @click="submitWhitelist">确认</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  deleteVulnerability,
  getVulnerability,
  getWorkflowProgress,
  listDispositionHistory,
  listVulnFields,
  listVulnerabilityOpLogs,
  recalculateVpt,
  updateDisposition,
  type VulnFieldDef,
  type Vulnerability,
  type VulnDispositionHistory,
  type VulnDispositionPayload,
  type VulnOpLog,
  type VulnWorkflowProgress,
} from '@/api/vuln'
import { addBaselineItem, listBaselines, type VulnBaseline } from '@/api/baseline'
import { listRegulatoryHitsByVuln, type RegulatoryHit } from '@/api/regulatory'
import {
  downloadWhitelistAttachment,
  getWhitelist,
  uploadWhitelistAttachment,
  whitelistVulnerability,
  type WhitelistAttachment,
} from '@/api/whitelist'
import { listAppSubsystems, listAppSystems, listProjects, type AppSubsystem, type AppSystem, type ProjectAsset } from '@/api/asset'
import { getWorkOrderByVuln, type WorkOrderDetail } from '@/api/workOrder'
import {
  acceptInterpret,
  generateInterpret,
  getLatestInterpret,
  type AiSuggestion,
  type InterpretResult,
} from '@/api/ai'
import { useAiFeature } from '@/composables/useAiFeature'
import VulnEditDialog from '@/components/vuln/VulnEditDialog.vue'
import HandlerProcessPopover from '@/components/vuln/HandlerProcessPopover.vue'
import { usePermission } from '@/composables/usePermission'
import { formatDateTime } from '@/utils/datetime'
import { tagChipStyle } from '@/utils/tagStyle'
import { severityLabel, severityTagType } from '@/utils/severity'
import { useRouter } from 'vue-router'

const { can, canAny } = usePermission()
const { aiEnabled } = useAiFeature()
const router = useRouter()

const route = useRoute()
const id = computed(() => Number(route.params.id))
const item = ref<Vulnerability | null>(null)
const vptSaving = ref(false)
const catalogFields = ref<VulnFieldDef[]>([])
const loading = ref(false)
const activeTab = ref('basic')
const logs = ref<VulnOpLog[]>([])
const logsLoading = ref(false)
const acting = ref(false)
const flowLoading = ref(false)
const activeWorkOrder = ref<WorkOrderDetail | null>(null)
const baselineDlg = ref(false)
const baselineSaving = ref(false)
const baselineOptions = ref<VulnBaseline[]>([])
const baselineForm = reactive({
  baselineId: undefined as number | undefined,
  planFixAt: '' as string,
  planNote: '',
})
const whitelistDlg = ref(false)
const whitelistSaving = ref(false)
const whitelistFiles = ref<WhitelistAttachment[]>([])
const whitelistPendingFiles = ref<File[]>([])
const whitelistForm = reactive({
  expiresAt: '' as string,
  reason: '',
})
const regulatoryHits = ref<RegulatoryHit[]>([])
const aiLoading = ref(false)
const aiAccepting = ref(false)
const aiSuggestion = ref<AiSuggestion<InterpretResult> | null>(null)
const aiApply = reactive({
  remediation: true,
  description: false,
  impact: false,
})
const canEditAi = computed(() => can('vuln.detail.edit') || can('vuln.list.edit') || can('vuln.list.create'))

/** 工单办理入口：需「我的待办」或「工单办理」页权限，避免只读账号看到无效主按钮 */
const canHandleWorkOrder = computed(() => canAny('vuln.workorder', 'vuln.todo'))

/** 有活跃工单时默认走流程改状态；强制改状态权限可绕过 */
const canForceStatus = computed(() =>
  canAny('vuln.detail.forceDisposition', 'vuln.list.forceDisposition'),
)
const canChangeStatus = computed(() => {
  if (activeWorkOrder.value) return canForceStatus.value
  return canAny('vuln.detail.disposition', 'vuln.list.disposition', 'vuln.detail.forceDisposition', 'vuln.list.forceDisposition')
})
const history = ref<VulnDispositionHistory[]>([])
const workflow = ref<VulnWorkflowProgress | null>(null)
const editVisible = ref(false)
const editId = ref<number | null>(null)
const scaCollapse = ref(['sca'])

const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])

const intelStatusMap: Record<string, string> = {
  PUBLIC: '已公开',
  FIXED: '已修复',
  HAS_POC: '存在 PoC',
  IN_THE_WILD: '在野利用',
}

const dependencyScopeMap: Record<string, string> = {
  DIRECT: '直接依赖',
  TRANSITIVE: '传递依赖',
}

const attackVectorMap: Record<string, string> = {
  N: '网络 (Network)',
  A: '相邻 (Adjacent)',
  L: '本地 (Local)',
  P: '物理 (Physical)',
}

const isScaVuln = computed(() => {
  const v = item.value
  if (!v) return false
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
})

const catalogKeySet = computed(() => new Set(catalogFields.value.map((f) => f.fieldKey)))

const catalogDisplayFields = computed(() => {
  const cf = item.value?.customFields || {}
  return catalogFields.value.map((f) => {
    const raw = cf[f.fieldKey]
    const empty = raw == null || raw === ''
    return {
      fieldKey: f.fieldKey,
      label: f.label,
      fieldType: f.fieldType,
      span2: f.fieldType === 'TEXTAREA',
      isUrl: f.fieldType === 'URL',
      display: empty ? '-' : formatCustomValue(raw),
    }
  })
})

const leftoverCustomFields = computed(() => {
  const cf = item.value?.customFields
  if (!cf) return [] as [string, unknown][]
  return Object.entries(cf).filter(
    ([key, val]) => !catalogKeySet.value.has(key) && val != null && val !== '',
  )
})

const statusMap: Record<string, string> = {
  PENDING: '未处置',
  IN_PROGRESS: '处置中',
  FIXED: '已修复',
  CLOSED: '已关闭',
  FALSE_POSITIVE: '误报',
  ACCEPTED: '风险接受',
}

const referenceLinks = computed(() =>
  (item.value?.referencesText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean),
)

const mainStages = computed(() => (workflow.value?.stages || []).filter((s) => !s.isMark && s.type !== 'MARK'))

const activeStep = computed(() => {
  const idx = mainStages.value.findIndex((s) => s.current)
  return idx >= 0 ? idx : mainStages.value.filter((s) => s.reached).length - 1
})

const currentStageName = computed(() => {
  const cur = mainStages.value.find((s) => s.current)
  if (cur) return cur.name
  return stageName(workflow.value?.currentStageCode || '')
})

function whitelistTag(item: { whitelistExpiresAt?: string }) {
  if (!item.whitelistExpiresAt) return '已加白 · 永久'
  const end = new Date(item.whitelistExpiresAt)
  const today = new Date()
  const startUtc = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())
  const endUtc = Date.UTC(end.getFullYear(), end.getMonth(), end.getDate())
  const days = Math.round((endUtc - startUtc) / 86400000)
  if (days < 0) return `已加白 · ${formatDateTime(item.whitelistExpiresAt)}`
  if (days === 0) return '已加白 · 今天到期'
  return `已加白 · 剩余 ${days} 天`
}

function statusLabel(code: string) {
  if (!code) return '-'
  return statusMap[code] || code
}

function intelStatusLabel(code: string) {
  return intelStatusMap[code] || code
}

function dependencyScopeLabel(code: string) {
  return dependencyScopeMap[code] || code
}

function attackVectorLabel(code?: string) {
  if (!code) return '-'
  return attackVectorMap[code] || code
}

function formatCustomValue(val: unknown) {
  if (val == null) return '-'
  if (typeof val === 'string') return val
  try {
    return JSON.stringify(val)
  } catch {
    return String(val)
  }
}

function stageName(code: string) {
  const hit = (workflow.value?.stages || []).find((s) => s.code === code)
  if (hit) return hit.name
  const map: Record<string, string> = {
    PENDING: '待确认',
    FIXING: '修复中',
    VERIFIED: '已验证',
    CLOSED: '已关闭',
    FALSE_POSITIVE: '误报',
  }
  return map[code] || code || '-'
}

function isHttp(s: string) {
  return /^https?:\/\//i.test(s)
}

function assetLabel(assetId: number | undefined, kind: 'project' | 'system' | 'subsystem') {
  if (assetId == null) return '-'
  if (kind === 'project') {
    const p = projects.value.find((x) => x.id === assetId)
    return p ? `${p.name}（${p.code}）` : String(assetId)
  }
  if (kind === 'system') {
    const s = systems.value.find((x) => x.id === assetId)
    return s ? `${s.name}（${s.code}）` : String(assetId)
  }
  const sub = subsystems.value.find((x) => x.id === assetId)
  return sub ? `${sub.name}（${sub.code}）` : String(assetId)
}

function timelineType(log: VulnOpLog) {
  if (!log.success) return 'danger'
  if (log.title.includes('强制') || log.title.includes('关闭') || (log.action === 'DISPOSITION' && log.detail?.includes('CLOSED'))) {
    return 'warning'
  }
  if (log.title.includes('误报') || log.title.includes('风险接受')) return 'primary'
  return 'success'
}

function historyType(h: VulnDispositionHistory) {
  if (h.actionCode.includes('FALSE_POSITIVE') || h.actionCode.includes('RISK')) return 'warning'
  if (h.actionCode === 'FORCE_CLOSE' || h.toStatus === 'CLOSED') return 'success'
  return 'primary'
}

function formatLogDetail(detail: string) {
  return detail
    .replace(/\bstatus=([A-Z_]+)/g, (_, s: string) => `状态=${statusMap[s] || s}`)
    .replace(/\bvulnId=/g, '漏洞ID=')
    .replace(/\bid=/g, '漏洞ID=')
}

async function loadAssets() {
  try {
    const [p, s, sub] = await Promise.all([listProjects(), listAppSystems(), listAppSubsystems()])
    projects.value = p.data
    systems.value = s.data
    subsystems.value = sub.data
  } catch {
    // optional enrichment
  }
}

async function load() {
  loading.value = true
  try {
    const { data } = await getVulnerability(id.value)
    item.value = data
    whitelistFiles.value = []
    if (data.whitelistRuleId) {
      try {
        const rule = await getWhitelist(data.whitelistRuleId)
        whitelistFiles.value = rule.data.attachments || []
      } catch {
        whitelistFiles.value = []
      }
    }
    try {
      const cat = await listVulnFields(data.sourceTypeCode)
      catalogFields.value = cat.data || []
    } catch {
      catalogFields.value = []
    }
    try {
      const hits = await listRegulatoryHitsByVuln(id.value)
      regulatoryHits.value = hits.data || []
    } catch {
      regulatoryHits.value = []
    }
    return true
  } catch (e) {
    item.value = null
    logs.value = []
    history.value = []
    workflow.value = null
    activeWorkOrder.value = null
    regulatoryHits.value = []
    aiSuggestion.value = null
    ElMessage.error((e as Error).message)
    return false
  } finally {
    loading.value = false
  }
}

async function recalcThis() {
  if (!id.value) return
  vptSaving.value = true
  try {
    const { data } = await recalculateVpt({ scope: 'VULN', id: id.value })
    ElMessage.success(`已提交计算 #${data.runId}，稍后刷新可看到分数`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    vptSaving.value = false
  }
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

async function loadLogs() {
  if (!id.value) return
  logsLoading.value = true
  try {
    const { data } = await listVulnerabilityOpLogs(id.value, { page: 0, size: 50 })
    logs.value = data.content
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    logsLoading.value = false
  }
}

async function loadFlow() {
  if (!id.value) return
  flowLoading.value = true
  try {
    const [h, w] = await Promise.all([
      listDispositionHistory(id.value),
      getWorkflowProgress(id.value),
    ])
    history.value = h.data
    workflow.value = w.data
    try {
      const { data } = await getWorkOrderByVuln(id.value)
      activeWorkOrder.value = data
    } catch {
      activeWorkOrder.value = null
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    flowLoading.value = false
  }
}

function openEdit() {
  editId.value = id.value
  editVisible.value = true
}

async function onEdited(data: Vulnerability) {
  item.value = data
  await Promise.all([load(), loadLogs(), loadFlow()])
}

async function onDeleteVuln() {
  if (!item.value) return
  try {
    await ElMessageBox.confirm(
      `确认删除漏洞「${item.value.title}」？删除后列表不可见；若存在活跃工单须先结束工单。`,
      '删除确认',
      { type: 'warning' },
    )
  } catch {
    return
  }
  acting.value = true
  try {
    await deleteVulnerability(id.value)
    ElMessage.success('已删除')
    router.push('/vulnerabilities')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function confirmDisposition(
  payload: VulnDispositionPayload,
  actionName: string,
  boxType: 'warning' | 'error' | 'info' = 'warning',
) {
  if (!item.value || acting.value) return
  const current = statusLabel(item.value.dispositionStatus)
  const isFp = payload.markFalsePositive || payload.dispositionStatus === 'FALSE_POSITIVE'
  const isRa = payload.markRiskAccepted || payload.dispositionStatus === 'ACCEPTED'
  const forceClose = !!payload.forceClose
  const target = isFp || isRa ? '已关闭' : statusLabel(payload.dispositionStatus)
  const dangerHint = forceClose
    ? '此操作为强制关闭，将直接终结当前处置流程，且不可轻易恢复。'
    : isFp
      ? '误报是标记：确认后将打上「误报」标记，并关闭该漏洞（处置状态变为已关闭）。'
      : isRa
        ? '风险接受是标记：确认后将打上「风险接受」标记，并关闭该漏洞。'
        : `确认将处置状态从「${current}」变更为「${target}」。`

  try {
    await ElMessageBox.confirm(
      `<div style="line-height:1.6">
        <p><b>操作：</b>${actionName}</p>
        <p><b>漏洞：</b>#${id.value} ${item.value.title}</p>
        <p><b>当前状态：</b>${current} → <b>目标状态：</b>${target}${isFp ? ' + 误报标记' : ''}${isRa ? ' + 风险接受标记' : ''}</p>
        <p style="color:${forceClose || isFp || isRa ? '#b91c1c' : '#6b7280'};margin-top:8px">${dangerHint}</p>
        <p>是否继续？</p>
      </div>`,
      '二次确认',
      {
        confirmButtonText: '确认执行',
        cancelButtonText: '取消',
        type: boxType,
        dangerouslyUseHTMLString: true,
        distinguishCancelAndClose: true,
      },
    )
  } catch {
    return
  }

  acting.value = true
  try {
    const { data } = await updateDisposition(id.value, payload)
    item.value = await getVulnerability(id.value).then((r) => r.data).catch(() => data)
    ElMessage.success(`${actionName}成功`)
    await Promise.all([loadLogs(), loadFlow()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    acting.value = false
  }
}

async function openBaselineDlg() {
  baselineForm.baselineId = undefined
  baselineForm.planFixAt = ''
  baselineForm.planNote = ''
  try {
    const { data } = await listBaselines({ status: 'ACTIVE', size: 100 })
    baselineOptions.value = data.content || []
    if (!baselineOptions.value.length) {
      ElMessage.warning('暂无生效中基线')
      return
    }
    baselineDlg.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function submitBaseline() {
  if (!baselineForm.baselineId) {
    ElMessage.warning('请选择基线')
    return
  }
  baselineSaving.value = true
  try {
    await addBaselineItem(baselineForm.baselineId, {
      vulnerabilityId: id.value,
      planFixAt: baselineForm.planFixAt || undefined,
      planNote: baselineForm.planNote || undefined,
    })
    ElMessage.success('已加入基线')
    baselineDlg.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    baselineSaving.value = false
  }
}

function openWhitelistDlg() {
  whitelistForm.expiresAt = ''
  whitelistForm.reason = ''
  whitelistPendingFiles.value = []
  whitelistDlg.value = true
}

function onWhitelistFiles(ev: Event) {
  const input = ev.target as HTMLInputElement
  whitelistPendingFiles.value = input.files ? [...input.files] : []
}

async function downloadProof(file: WhitelistAttachment) {
  if (!item.value?.whitelistRuleId) return
  try {
    await downloadWhitelistAttachment(item.value.whitelistRuleId, file)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function submitWhitelist() {
  if (!whitelistForm.reason.trim()) {
    ElMessage.warning('请填写加白原因')
    return
  }
  whitelistSaving.value = true
  try {
    const created = await whitelistVulnerability(id.value, {
      reason: whitelistForm.reason.trim(),
      expiresAt: whitelistForm.expiresAt || null,
    })
    if (whitelistPendingFiles.value.length && created.data.id) {
      try {
        for (const file of whitelistPendingFiles.value) {
          await uploadWhitelistAttachment(created.data.id, file)
        }
      } catch (err) {
        ElMessage.warning(`已加白。证明材料没传上：${(err as Error).message}。可在白名单里补传。`)
        whitelistDlg.value = false
        await load()
        return
      }
    }
    ElMessage.success('已加白')
    whitelistDlg.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    whitelistSaving.value = false
  }
}

onMounted(async () => {
  await loadAssets()
  if (await load()) {
    await Promise.all([loadLogs(), loadFlow()])
  }
})
watch(id, async () => {
  aiSuggestion.value = null
  if (await load()) {
    await Promise.all([loadLogs(), loadFlow()])
  }
})
watch(activeTab, (t) => {
  if (t === 'ai' && aiEnabled.value && !aiSuggestion.value) {
    loadLatestInterpret()
  }
})

async function loadLatestInterpret() {
  if (!aiEnabled.value || !id.value) return
  try {
    const { data } = await getLatestInterpret(id.value)
    if (data && typeof data === 'object' && 'id' in data) {
      aiSuggestion.value = data as AiSuggestion<InterpretResult>
    }
  } catch {
    // optional
  }
}

async function runInterpret() {
  aiLoading.value = true
  try {
    const { data } = await generateInterpret(id.value)
    aiSuggestion.value = data
    ElMessage.success('已生成解读')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    aiLoading.value = false
  }
}

async function acceptAi() {
  if (!aiSuggestion.value) return
  if (!aiApply.remediation && !aiApply.description && !aiApply.impact) {
    ElMessage.warning('请至少勾选一项写入字段')
    return
  }
  await ElMessageBox.confirm('将把勾选内容写入本条漏洞，不改变处置状态。确认？', '采纳解读', { type: 'warning' })
  aiAccepting.value = true
  try {
    const { data } = await acceptInterpret(aiSuggestion.value.id, {
      applyRemediation: aiApply.remediation,
      applyDescription: aiApply.description,
      applyImpact: aiApply.impact,
    })
    aiSuggestion.value = data
    await load()
    ElMessage.success('已写入，请在基本信息中核对')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    aiAccepting.value = false
  }
}
</script>

<style scoped>
.vuln-preview {
  width: 100%;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--el-fill-color-light);
  font-size: 13px;
  line-height: 1.5;
}
.vuln-preview-meta {
  margin-top: 4px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.detail-topbar {
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
}
.detail-topbar-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
  flex: 1;
}
.back-btn {
  color: var(--muted);
  flex-shrink: 0;
}
.back-arrow {
  margin-right: 2px;
}
.detail-title-block {
  min-width: 0;
  flex: 1;
}
.detail-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.detail-title-row h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  line-height: 1.3;
}
.detail-id {
  font-size: 13px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  justify-content: flex-end;
  flex-shrink: 0;
}
.detail-card {
  margin-bottom: 12px;
}
.detail-tabs-wrap {
  position: relative;
}
.detail-tabs :deep(.el-tabs__header) {
  margin-bottom: 16px;
  padding-right: 280px;
}
.vpt-badge {
  position: absolute;
  top: -2px;
  right: 0;
  z-index: 3;
  display: inline-flex;
  align-items: baseline;
  gap: 8px;
  margin: 0;
  border: 0;
  border-radius: 8px;
  padding: 6px 14px 7px;
  color: #fff;
  background: #64748b;
  cursor: default;
  line-height: 1;
}
.vpt-badge.is-P0 { background: #dc2626; }
.vpt-badge.is-P1 { background: #ea580c; }
.vpt-badge.is-P2 { background: #d97706; }
.vpt-badge.is-P3 { background: #2563eb; }
.vpt-badge-kicker {
  font-size: 12px;
  opacity: 0.92;
}
.vpt-badge-level {
  font-size: 20px;
  font-weight: 700;
}
.vpt-badge-score {
  font-size: 18px;
  font-weight: 650;
}
.vpt-badge-due {
  font-size: 12px;
  opacity: 0.95;
}
.vpt-pop-title {
  margin-bottom: 8px;
  font-weight: 650;
}
.vpt-pop-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.vpt-pop-table th,
.vpt-pop-table td {
  padding: 6px 8px;
  border-bottom: 1px solid var(--el-border-color-lighter);
  text-align: left;
  vertical-align: top;
}
.vpt-pop-table th:last-child,
.vpt-pop-table td:last-child {
  text-align: right;
  white-space: nowrap;
}
.vpt-pop-empty {
  margin: 0;
  color: var(--el-text-color-secondary);
}
.vpt-pop-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 8px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.detail-basic-desc {
  width: 100%;
  table-layout: fixed;
}
.detail-basic-desc :deep(.el-descriptions__label) {
  width: 132px !important;
  min-width: 132px !important;
  max-width: 132px !important;
  box-sizing: border-box;
  white-space: nowrap;
  line-height: 1.4;
  padding: 10px 12px !important;
}
.detail-basic-desc :deep(.el-descriptions__content) {
  min-width: 0;
  word-break: break-word;
  overflow-wrap: anywhere;
}
.sca-collapse {
  margin: 16px 0 8px;
}
.sca-collapse :deep(.el-collapse-item__header) {
  font-weight: 600;
  font-size: 14px;
}
.sca-block-title {
  margin: 14px 0 8px;
  font-size: 13px;
  font-weight: 600;
  color: var(--muted);
}
.sca-block-title:first-child {
  margin-top: 0;
}
.mono.wrap {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  word-break: break-all;
  white-space: pre-wrap;
}
.tab-toolbar {
  display: flex;
  justify-content: flex-end;
  margin-bottom: 8px;
}
.status-cell {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.flow-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  margin-bottom: 14px;
  font-size: 13px;
  color: var(--muted);
}
.wo-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
  padding: 12px 14px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 6px;
  background: var(--el-fill-color-blank);
}
.wo-card-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  margin-bottom: 4px;
}
.wo-card-meta {
  font-size: 13px;
  color: var(--muted);
}
.flow-steps {
  margin: 8px 0 16px;
}
.mark-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}
.sub-title {
  margin: 8px 0 12px;
  font-size: 14px;
  font-weight: 600;
}
.section-title {
  margin: 18px 0 10px;
  font-size: 15px;
  font-weight: 600;
}
.section-title:first-of-type {
  margin-top: 16px;
}
.text-block {
  padding: 12px 14px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--code-text);
  font-size: 13px;
  line-height: 1.7;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.03);
}
.text-block.pre {
  white-space: pre-wrap;
  word-break: break-word;
}
.text-block.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  word-break: break-all;
}
.ref-line + .ref-line {
  margin-top: 4px;
}
.log-card {
  margin-top: 0;
}
.log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.log-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
}
.log-item-main {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}
.log-item-title {
  font-weight: 600;
}
.log-item-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
  color: #6b7280;
  margin-bottom: 2px;
}
.log-item-detail {
  font-size: 13px;
  color: #4b5563;
}
.reg-hits {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.reg-hit-tag {
  cursor: pointer;
}
.ai-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
}
.ai-result .section-title {
  margin-top: 16px;
}
.ai-accept {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}
</style>
