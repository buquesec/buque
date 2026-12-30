<template>
  <div class="page">
    <div class="page-topbar">
      <h1>任务列表</h1>
      <div class="toolbar-actions">
        <el-button
          v-if="can('discovery.tasks.delete') || can('discovery.tasks.sync')"
          type="danger"
          plain
          :disabled="!selectedIds.length"
          @click="batchDelete"
        >批量删除</el-button>
        <el-button v-if="can('discovery.tasks.sync')" type="primary" @click="$router.push('/discovery/sync')">
          发起检测任务
        </el-button>
        <el-button v-if="can('discovery.compare')" @click="$router.push('/discovery/compare')">扫描对比</el-button>
        <el-button
          v-if="canAny('discovery.tasks.export', 'discovery.tasks')"
          :disabled="!selectedIds.length"
          :loading="exporting"
          @click="openExport(selectedIds)"
        >导出报告</el-button>
        <el-button @click="load">刷新</el-button>
      </div>
    </div>

    <div class="page-body">
      <el-card shadow="never" class="proto-card filter-card" style="margin-bottom: 12px">
        <el-form class="filter-form" label-width="90px" @submit.prevent>
          <div class="filter-row">
            <el-form-item label="关键词">
              <el-input v-model="filters.keyword" clearable placeholder="任务名称 / ID / 工具实例" @keyup.enter="search" />
            </el-form-item>
            <el-form-item label="项目">
              <el-select
                v-model="filters.projectAssetId"
                clearable
                filterable
                placeholder="全部"
                class="filter-ctl"
                @change="onProjectChange"
              >
                <el-option v-for="p in scopedProjects" :key="p.id" :label="p.name" :value="p.id" />
              </el-select>
            </el-form-item>
            <el-form-item label="应用系统">
              <el-select
                v-model="filters.appSystemId"
                clearable
                filterable
                placeholder="全部"
                class="filter-ctl"
                @change="onSystemChange"
              >
                <el-option v-for="s in filteredSystems" :key="s.id" :label="s.name" :value="s.id" />
              </el-select>
            </el-form-item>
            <el-form-item label="系统模块">
              <el-select v-model="filters.appSubsystemId" clearable filterable placeholder="全部" class="filter-ctl">
                <el-option v-for="s in filteredSubsystems" :key="s.id" :label="s.name" :value="s.id" />
              </el-select>
            </el-form-item>
            <el-form-item class="filter-actions" label-width="0">
              <el-button type="primary" @click="search">查询</el-button>
              <el-button @click="resetFilters">重置</el-button>
              <el-button link type="primary" @click="filtersExpanded = !filtersExpanded">
                {{ filtersExpanded ? '收起' : '展开' }}
                <span class="expand-icon">{{ filtersExpanded ? '▲' : '▼' }}</span>
              </el-button>
            </el-form-item>
          </div>
          <div v-if="filtersExpanded" class="filter-row filter-row-extra">
            <el-form-item label="状态">
              <el-select v-model="filters.status" clearable placeholder="全部" class="filter-ctl">
                <el-option label="暂存" value="DRAFT" />
                <el-option label="待开始" value="PENDING" />
                <el-option label="进行中" value="RUNNING" />
                <el-option label="已完成" value="COMPLETED" />
                <el-option label="异常" value="FAILED" />
              </el-select>
            </el-form-item>
            <el-form-item label="工具实例">
              <el-select v-model="filters.toolInstanceId" clearable filterable placeholder="全部" class="filter-ctl">
                <el-option v-for="t in tools" :key="t.code" :label="`${t.name} (${t.code})`" :value="t.code" />
              </el-select>
            </el-form-item>
            <el-form-item label="创建人">
              <el-select v-model="filters.createdBy" clearable filterable placeholder="全部" class="filter-ctl">
                <el-option
                  v-for="u in users"
                  :key="u.id"
                  :label="u.displayName || u.username"
                  :value="u.id"
                />
              </el-select>
            </el-form-item>
            <el-form-item label="创建时间">
              <el-date-picker
                v-model="filters.createdRange"
                type="daterange"
                value-format="YYYY-MM-DD"
                range-separator="至"
                start-placeholder="开始"
                end-placeholder="结束"
                class="filter-ctl"
              />
            </el-form-item>
          </div>
        </el-form>
      </el-card>
      <p v-if="filters.gateResult === 'FAIL'" class="gate-hint">当前只显示近 7 天门禁失败的任务，与态势卡片同一口径。</p>

      <el-card shadow="never" class="proto-card">
        <div v-if="selectedIds.length" class="selection-bar">已选 {{ selectedIds.length }} 条</div>
        <el-table
          :data="rows"
          v-loading="loading"
          stripe
          border
          table-layout="fixed"
          class="task-table"
          @selection-change="onSelect"
        >
          <el-table-column type="selection" width="48" />
          <el-table-column prop="taskNo" label="任务编号" width="210" show-overflow-tooltip>
            <template #default="{ row }">{{ row.taskNo || row.id }}</template>
          </el-table-column>
          <el-table-column prop="name" label="任务名称" min-width="160" show-overflow-tooltip />
          <el-table-column label="状态" width="90">
            <template #default="{ row }">
              <el-tag
                v-if="isFailed(row.status)"
                type="danger"
                effect="plain"
                size="small"
                class="status-click"
                @click="showError(row)"
              >{{ statusLabel(row.status) }}</el-tag>
              <el-tag v-else :type="statusTagType(row.status)" effect="plain" size="small">
                {{ statusLabel(row.status) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="门禁" width="100">
            <template #default="{ row }">
              <el-tag v-if="row.gateResult === 'PASS'" type="success" effect="plain" size="small">通过</el-tag>
              <el-tag
                v-else-if="row.gateResult === 'FAIL'"
                type="danger"
                effect="plain"
                size="small"
                class="status-click"
                :title="formatGateReason(row)"
                @click="showGate(row)"
              >不通过</el-tag>
              <span v-else class="muted">—</span>
            </template>
          </el-table-column>
          <el-table-column prop="toolInstanceId" label="工具实例" width="120" show-overflow-tooltip />
          <el-table-column label="创建人" width="100" show-overflow-tooltip>
            <template #default="{ row }">{{ row.createdByName || '-' }}</template>
          </el-table-column>
          <el-table-column label="最后处理人" width="120" show-overflow-tooltip>
            <template #default="{ row }">{{ row.lastHandledByName || '-' }}</template>
          </el-table-column>
          <el-table-column label="项目" min-width="100" show-overflow-tooltip>
            <template #default="{ row }">{{ row.projectAssetName || '-' }}</template>
          </el-table-column>
          <el-table-column label="应用系统" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">
              {{
                row.appSystemName
                  ? row.appSystemVersion
                    ? `${row.appSystemName} · ${row.appSystemVersion}`
                    : row.appSystemName
                  : '-'
              }}
            </template>
          </el-table-column>
          <el-table-column label="系统模块" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">
              {{
                row.appSubsystemName
                  ? row.appSubsystemVersion
                    ? `${row.appSubsystemName} · ${row.appSubsystemVersion}`
                    : row.appSubsystemName
                  : '-'
              }}
            </template>
          </el-table-column>
          <el-table-column label="仓库" min-width="160" show-overflow-tooltip>
            <template #default="{ row }">
              {{ row.repoUrl ? `${row.repoType || 'GIT'} · ${row.repoUrl}` : '-' }}
            </template>
          </el-table-column>
          <el-table-column label="创建时间" width="168" show-overflow-tooltip>
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
          <el-table-column label="开始时间" width="168" show-overflow-tooltip>
            <template #default="{ row }">{{ formatDateTime(row.startedAt) }}</template>
          </el-table-column>
          <el-table-column label="结束时间" width="168" show-overflow-tooltip>
            <template #default="{ row }">{{ formatDateTime(row.finishedAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" :width="opsColWidth" fixed="right">
            <template #default="{ row }">
              <!-- 同一行动作位置固定。当前状态不能做的仍占位，灰色且不可点。能重新扫描时不提供拉取。 -->
              <div class="row-ops">
                <el-tooltip content="查看" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button link type="primary" @click="openDetail(row)"><el-icon><View /></el-icon></el-button>
                  </span>
                </el-tooltip>
                <el-tooltip v-if="canContinue" :content="continueTip(row)" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button link type="primary" :disabled="!isDraft(row.status)" @click="continueDraft(row)">
                      <el-icon><Notebook /></el-icon>
                    </el-button>
                  </span>
                </el-tooltip>
                <el-tooltip v-if="canRunScan" :content="runTip(row)" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button
                      link
                      type="warning"
                      :disabled="!canRerun(row)"
                      :loading="rerunningId === row.id"
                      @click="openRerun(row)"
                    >
                      <el-icon><RefreshRight /></el-icon>
                    </el-button>
                  </span>
                </el-tooltip>
                <el-tooltip v-if="canPullRow" :content="pullTip(row)" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button
                      link
                      type="warning"
                      :disabled="!pullEnabled(row)"
                      :loading="syncPullingId === row.id"
                      @click="openSyncPull(row)"
                    >
                      <el-icon><Download /></el-icon>
                    </el-button>
                  </span>
                </el-tooltip>
                <el-tooltip v-if="canExportRow" content="导出报告" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button
                      link
                      type="primary"
                      :loading="exportingId === row.id"
                      @click="openExport([row.id])"
                    >
                      <el-icon><Document /></el-icon>
                    </el-button>
                  </span>
                </el-tooltip>
                <el-tooltip v-if="canEditTask" content="编辑" placement="top" :show-after="300">
                  <span class="op-slot">
                    <el-button link type="primary" @click="openEdit(row)"><el-icon><EditPen /></el-icon></el-button>
                  </span>
                </el-tooltip>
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
            :page-sizes="[10, 20, 50, 100]"
            :current-page="page + 1"
            @current-change="onPage"
            @size-change="onSize"
          />
        </div>
      </el-card>
    </div>

    <el-dialog v-model="editDlg" title="编辑任务" width="640px" destroy-on-close>
      <el-form label-width="110px">
        <el-form-item :required="!isDraft(editStatus)" label="任务名称">
          <el-input v-model="editForm.name" maxlength="256" show-word-limit />
        </el-form-item>
        <el-form-item :required="!isDraft(editStatus)" label="工具实例">
          <el-select
            v-model="editForm.toolInstanceId"
            filterable
            style="width: 100%"
            @change="applyEditCredsFromInstance"
          >
            <el-option
              v-for="t in tools"
              :key="t.code"
              :label="`${t.name} (${t.code})`"
              :value="t.code"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="项目">
          <el-select
            v-model="editForm.projectAssetId"
            clearable
            filterable
            style="width: 100%"
            @change="onEditProjectChange"
          >
            <el-option v-for="p in scopedProjects" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="应用系统">
          <el-select
            v-model="editForm.appSystemId"
            clearable
            filterable
            style="width: 100%"
            @change="onEditSystemChange"
          >
            <el-option v-for="s in editFilteredSystems" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统模块">
          <el-select
            v-model="editForm.appSubsystemId"
            clearable
            filterable
            style="width: 100%"
            @change="onEditSubsystemChange"
          >
            <el-option v-for="s in editFilteredSubsystems" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统模块版本">
          <el-select
            v-model="editForm.appSubsystemVersionId"
            clearable
            filterable
            style="width: 100%"
            :disabled="!editForm.appSubsystemId"
            :loading="editVersionLoading"
            placeholder="不选则用最新版本"
          >
            <el-option
              v-for="v in editSubsystemVersions"
              :key="v.id"
              :label="v.latest ? `${v.version}（最新）` : v.version"
              :value="v.id"
            />
          </el-select>
        </el-form-item>
        <template v-if="!editIsDependencyTrack">
        <el-form-item label="仓库类型">
          <el-radio-group v-model="editForm.repoType">
            <el-radio-button value="GIT">Git</el-radio-button>
            <el-radio-button value="SVN">SVN</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="仓库地址">
          <el-input
            v-model="editForm.repoUrl"
            clearable
            placeholder="仅填地址，勿带 @ 分支。例：https://git.example.com/org/app.git"
          />
        </el-form-item>
        <el-form-item label="分支">
          <el-input v-model="editForm.repoBranch" clearable placeholder="main" />
        </el-form-item>
        <el-form-item label="仓库账号">
          <el-input v-model="editForm.repoUsername" clearable placeholder="默认用工具实例" />
        </el-form-item>
        <el-form-item label="仓库密码">
          <el-input
            v-model="editForm.repoPassword"
            type="password"
            show-password
            clearable
            placeholder="默认用工具实例"
          />
        </el-form-item>
        <el-form-item
          v-if="can('discovery.sync.run') || can('discovery.tools.test')"
          label=" "
        >
          <el-button :loading="testingRepo" @click="runEditRepoTest">连通性测试</el-button>
        </el-form-item>
        </template>
        <el-alert
          v-else
          type="info"
          :closable="false"
          show-icon
          title="该任务按系统模块名称、编码和模块版本同步 Dependency-Track，不使用仓库地址。"
        />
        <p v-if="!isDraft(editStatus)" class="edit-hint">执行中不可编辑</p>
      </el-form>
      <template #footer>
        <el-button @click="editDlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="saveEdit">暂存退出</el-button>
      </template>
    </el-dialog>

    <el-drawer
      v-model="detailDlg"
      title="任务执行详情"
      direction="rtl"
      size="720px"
      destroy-on-close
      class="detail-drawer"
    >
      <div v-loading="detailLoading" class="detail-drawer-body">
        <template v-if="detail">
          <el-descriptions :column="1" border size="small" class="detail-desc">
            <el-descriptions-item label="任务">#{{ detail.task.id }} · {{ detail.task.name }}</el-descriptions-item>
            <el-descriptions-item label="状态">{{ statusLabel(detail.task.status) }}</el-descriptions-item>
            <el-descriptions-item label="工具实例">{{ detail.task.toolInstanceId || '-' }}</el-descriptions-item>
            <el-descriptions-item label="项目">{{ detail.task.projectAssetName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="应用系统">
              {{
                detail.task.appSystemName
                  ? detail.task.appSystemVersion
                    ? `${detail.task.appSystemName} · ${detail.task.appSystemVersion}`
                    : detail.task.appSystemName
                  : '-'
              }}
            </el-descriptions-item>
            <el-descriptions-item label="系统模块">
              {{
                detail.task.appSubsystemName
                  ? detail.task.appSubsystemVersion
                    ? `${detail.task.appSubsystemName} · ${detail.task.appSubsystemVersion}`
                    : detail.task.appSubsystemName
                  : '-'
              }}
            </el-descriptions-item>
            <el-descriptions-item label="仓库">
              {{
                detail.task.repoUrl
                  ? `${detail.task.repoType || 'GIT'} · ${detail.task.repoUrl}${detail.task.repoBranch ? ' @ ' + detail.task.repoBranch : ''}`
                  : '-'
              }}
            </el-descriptions-item>
            <el-descriptions-item v-if="detail.task.gateResult" label="门禁策略">
              {{ (detail.task.gatePolicyNames && detail.task.gatePolicyNames.length)
                ? detail.task.gatePolicyNames.join('、')
                : (detail.task.gatePolicyName || '—') }}
            </el-descriptions-item>
            <el-descriptions-item label="创建人">{{ detail.task.createdByName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="最后处理人">{{ detail.task.lastHandledByName || '-' }}</el-descriptions-item>
            <el-descriptions-item label="最后处理时间">{{ formatDateTime(detail.task.lastHandledAt) }}</el-descriptions-item>
            <el-descriptions-item label="开始">{{ formatDateTime(detail.task.startedAt) }}</el-descriptions-item>
            <el-descriptions-item label="结束">{{ formatDateTime(detail.task.finishedAt) }}</el-descriptions-item>
          </el-descriptions>

          <div class="detail-summary">
            <el-tag effect="plain">全量 {{ detail.summary.findingCount }}</el-tag>
            <el-tag type="success" effect="plain">新增 {{ detail.summary.inserted }}</el-tag>
            <el-tag type="warning" effect="plain">更新 {{ detail.summary.updated }}</el-tag>
            <el-tag type="info" effect="plain">跳过 {{ detail.summary.skipped }}</el-tag>
            <el-tag type="danger" effect="plain">拒绝 {{ detail.summary.rejected }}</el-tag>
            <el-tag type="danger" effect="dark">自动关闭 {{ detail.summary.autoClosed ?? 0 }}</el-tag>
            <el-tag v-if="detail.task.gateResult === 'PASS'" type="success" effect="dark">
              门禁通过
            </el-tag>
            <el-tag
              v-else-if="detail.task.gateResult === 'FAIL'"
              type="danger"
              effect="dark"
            >门禁不通过{{ detail.task.gatePolicyName ? ` · ${detail.task.gatePolicyName}` : '' }} {{ detail.summary.gateHitCount ?? detail.task.gateHitCount ?? 0 }}</el-tag>
            <el-tag type="primary" effect="plain">基线命中 {{ detail.summary.baselineHitCount ?? (detail.baselineHits || []).length }}</el-tag>
            <el-tag type="success" effect="dark">白名单命中 {{ detail.summary.whitelistHitCount ?? (detail.whitelistHits || []).length }}</el-tag>
            <el-tag type="danger" effect="dark">监管命中 {{ detail.summary.regulatoryHitCount ?? (detail.regulatoryHits || []).length }}</el-tag>
          </div>

          <el-alert
            v-if="detail.task.gateResult === 'FAIL' && (detail.task.gateReason || detail.task.gatePolicyName)"
            type="warning"
            :closable="false"
            show-icon
            :title="formatGateReason(detail.task)"
            style="margin-bottom: 12px"
          />
          <el-alert
            v-else-if="detail.task.gateResult === 'PASS'"
            type="success"
            :closable="false"
            show-icon
            title="门禁通过"
            style="margin-bottom: 12px"
          />

          <el-alert
            v-if="detail.task.errorMessage"
            type="error"
            :closable="false"
            show-icon
            :title="detail.task.errorMessage"
            style="margin-bottom: 12px"
          />

          <div v-if="detailTab !== 'jobs'" class="detail-query">
            <el-input
              v-model="detailQuery.keyword"
              clearable
              placeholder="标题 / 第三方编号 / 漏洞ID / 位置"
              style="width: 240px"
              @keyup.enter="applyDetailQuery"
            />
            <el-select v-model="detailQuery.severity" clearable placeholder="级别" style="width: 120px">
              <el-option v-for="o in SEVERITY_OPTIONS" :key="o.value" :label="o.label" :value="o.value" />
            </el-select>
            <el-select v-model="detailQuery.disposition" clearable placeholder="处置状态" style="width: 130px">
              <el-option label="未处置" value="PENDING" />
              <el-option label="处置中" value="IN_PROGRESS" />
              <el-option label="已关闭" value="CLOSED" />
              <el-option label="误报" value="FALSE_POSITIVE" />
              <el-option label="已接受" value="ACCEPTED" />
            </el-select>
            <el-select
              v-if="detailTab === 'findings' || detailTab === 'allFindings'"
              v-model="detailQuery.ingestResult"
              clearable
              placeholder="入库结果"
              style="width: 130px"
            >
              <el-option label="新增" value="INSERTED" />
              <el-option label="更新" value="UPDATED" />
              <el-option label="跳过已有" value="SKIPPED_EXISTING" />
              <el-option label="拒绝" value="REJECTED" />
            </el-select>
            <el-button type="primary" @click="applyDetailQuery">查询</el-button>
            <el-button @click="resetDetailQuery">重置</el-button>
          </div>

          <el-tabs v-model="detailTab" @tab-change="onDetailTabChange">
            <el-tab-pane :label="`待跟踪 (${detail.pendingTrack.length})`" name="pending">
              <el-table :data="pagedPending" stripe border max-height="380" size="small">
                <el-table-column prop="vulnNo" label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="$router.push(`/vulnerabilities/${row.id}`)">{{ row.vulnNo || row.id }}</el-button>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column prop="location" label="位置" min-width="120" show-overflow-tooltip />
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredPending.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="!detail.pendingTrack.length" class="detail-empty">暂无待跟踪</p>
              <p v-else-if="!filteredPending.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
            <el-tab-pane :label="`基线命中 (${(detail.baselineHits || []).length})`" name="baseline">
              <el-table :data="pagedBaselineHits" stripe border max-height="380" size="small">
                <el-table-column prop="vulnNo" label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="$router.push(`/vulnerabilities/${row.id}`)">{{ row.vulnNo || row.id }}</el-button>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column prop="location" label="位置" min-width="120" show-overflow-tooltip />
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredBaselineHits.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="!(detail.baselineHits || []).length" class="detail-empty">暂无基线命中</p>
              <p v-else-if="!filteredBaselineHits.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
            <el-tab-pane :label="`白名单命中 (${(detail.whitelistHits || []).length})`" name="whitelist">
              <el-table :data="pagedWhitelistHits" stripe border max-height="380" size="small">
                <el-table-column prop="vulnNo" label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="$router.push(`/vulnerabilities/${row.id}`)">{{ row.vulnNo || row.id }}</el-button>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column prop="location" label="位置" min-width="120" show-overflow-tooltip />
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredWhitelistHits.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="!(detail.whitelistHits || []).length" class="detail-empty">暂无白名单命中</p>
              <p v-else-if="!filteredWhitelistHits.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
            <el-tab-pane :label="`监管命中 (${(detail.regulatoryHits || []).length})`" name="regulatory">
              <el-table :data="pagedRegulatoryHits" stripe border max-height="380" size="small">
                <el-table-column prop="vulnNo" label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="$router.push(`/vulnerabilities/${row.id}`)">{{ row.vulnNo || row.id }}</el-button>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="regulatoryNos" label="监管编号" min-width="150" show-overflow-tooltip>
                  <template #default="{ row }">
                    <el-button
                      v-if="row.regulatoryId"
                      link
                      type="primary"
                      @click="$router.push({ path: '/vulnerabilities/regulatory', query: { id: String(row.regulatoryId) } })"
                    >{{ row.regulatoryNos || '查看' }}</el-button>
                    <span v-else>{{ row.regulatoryNos || '-' }}</span>
                  </template>
                </el-table-column>
                <el-table-column label="监管来源" width="110" show-overflow-tooltip>
                  <template #default="{ row }">{{ row.regulatorySourceLabel || '-' }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column prop="location" label="位置" min-width="120" show-overflow-tooltip />
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredRegulatoryHits.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="!(detail.regulatoryHits || []).length" class="detail-empty">暂无监管命中</p>
              <p v-else-if="!filteredRegulatoryHits.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
            <el-tab-pane :label="`本次扫描发现 (${detail.findings.length})`" name="findings">
              <el-table :data="pagedFindings" stripe border max-height="380" size="small">
                <el-table-column label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button v-if="row.vulnerabilityId" link type="primary" @click="$router.push(`/vulnerabilities/${row.vulnerabilityId}`)">{{ row.vulnNo || row.vulnerabilityId }}</el-button>
                    <span v-else>-</span>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="160" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column label="入库结果" width="100">
                  <template #default="{ row }">{{ ingestResultLabel(row.ingestResult) }}</template>
                </el-table-column>
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredFindings.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="detail.findings.length && !filteredFindings.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
            <el-tab-pane :label="`同步作业 (${detail.syncJobs.length})`" name="jobs">
              <el-table :data="detail.syncJobs" stripe border max-height="320" size="small">
                <el-table-column prop="id" label="作业ID" width="80" />
                <el-table-column prop="status" label="状态" width="100" />
                <el-table-column prop="insertedCount" label="新增" width="70" />
                <el-table-column prop="updatedCount" label="更新" width="70" />
                <el-table-column prop="skippedCount" label="跳过" width="70" />
                <el-table-column prop="rejectedCount" label="拒绝" width="70" />
                <el-table-column prop="autoClosedCount" label="自动关闭" width="90" />
                <el-table-column label="门禁" min-width="140">
                  <template #default="{ row }">
                    <el-tag v-if="row.gateResult === 'PASS'" type="success" size="small" effect="plain">通过</el-tag>
                    <el-tag
                      v-else-if="row.gateResult === 'FAIL'"
                      type="danger"
                      size="small"
                      effect="plain"
                      :title="formatGateReason(row)"
                    >不通过{{ row.gatePolicyName ? ` · ${row.gatePolicyName}` : '' }}</el-tag>
                    <span v-else>—</span>
                  </template>
                </el-table-column>
                <el-table-column label="开始" min-width="170">
                  <template #default="{ row }">{{ formatDateTimeMs(row.createdAt) }}</template>
                </el-table-column>
                <el-table-column label="结束" min-width="170">
                  <template #default="{ row }">{{ formatDateTimeMs(row.finishedAt) }}</template>
                </el-table-column>
                <el-table-column label="耗时" width="90">
                  <template #default="{ row }">{{ durationLabel(row.createdAt, row.finishedAt) }}</template>
                </el-table-column>
              </el-table>
            </el-tab-pane>
            <el-tab-pane :label="`全量发现 (${(detail.allFindings || []).length})`" name="allFindings">
              <el-table :data="pagedAllFindings" stripe border max-height="380" size="small">
                <el-table-column label="漏洞编号" width="210">
                  <template #default="{ row }">
                    <el-button v-if="row.vulnerabilityId" link type="primary" @click="$router.push(`/vulnerabilities/${row.vulnerabilityId}`)">{{ row.vulnNo || row.vulnerabilityId }}</el-button>
                    <span v-else>-</span>
                  </template>
                </el-table-column>
                <el-table-column prop="title" label="标题" min-width="160" show-overflow-tooltip />
                <el-table-column label="级别" width="80">
                  <template #default="{ row }">{{ severityLabel(row.severityLevel) }}</template>
                </el-table-column>
                <el-table-column prop="vendorVulnId" label="第三方编号" min-width="120" show-overflow-tooltip />
                <el-table-column label="入库结果" width="100">
                  <template #default="{ row }">{{ ingestResultLabel(row.ingestResult) }}</template>
                </el-table-column>
                <el-table-column label="处置状态" width="90">
                  <template #default="{ row }">{{ dispositionLabel(row.dispositionStatus) }}</template>
                </el-table-column>
              </el-table>
              <div class="detail-pager">
                <el-pagination
                  background
                  small
                  layout="total, sizes, prev, pager, next"
                  :total="filteredAllFindings.length"
                  :page-size="detailPageSize"
                  :page-sizes="[10, 20, 50]"
                  :current-page="detailPage"
                  @current-change="onDetailPage"
                  @size-change="onDetailPageSize"
                />
              </div>
              <p v-if="!(detail.allFindings || []).length" class="detail-empty">暂无历史发现</p>
              <p v-else-if="!filteredAllFindings.length" class="detail-empty">无匹配项</p>
            </el-tab-pane>
          </el-tabs>
        </template>
      </div>
      <template #footer>
        <div class="detail-drawer-footer">
          <el-button
            v-if="detail && can('discovery.tasks.baseline')"
            type="warning"
            plain
            :disabled="!currentScanVulnIds.length"
            @click="openAddToBaseline"
          >加入安全基线</el-button>
          <el-button
            v-if="detail && canSyncPull(detail.task) && can('discovery.tasks.pull')"
            type="success"
            :loading="syncPullingId === detail.task.id"
            @click="openSyncPull(detail.task)"
          >拉取同步</el-button>
          <el-button
            v-if="detail"
            :loading="vptSaving"
            @click="recalcTask"
          >计算优先级</el-button>
          <el-button
            v-if="detail && canAny('discovery.tasks.export', 'discovery.tasks')"
            :loading="exportingId === detail.task.id"
            @click="openExport([detail.task.id])"
          >导出报告</el-button>
          <el-button type="primary" @click="detailDlg = false">关闭</el-button>
        </div>
      </template>
    </el-drawer>

    <el-dialog v-model="exportDlg" title="导出报告" width="520px" destroy-on-close>
      <el-form label-width="88px">
        <el-form-item label="范围">{{ exportTargets.length }} 个扫描任务</el-form-item>
        <ExportFormatField v-model="exportFormats" />
      </el-form>
      <template #footer>
        <el-button @click="exportDlg = false">取消</el-button>
        <el-button type="primary" :loading="exporting" @click="confirmExport">生成</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="baselineDlg" title="本次扫描加入安全基线" width="520px" destroy-on-close>
      <el-form label-width="110px">
        <el-form-item label="待加入">
          本次扫描发现共 <strong>{{ currentScanVulnIds.length }}</strong> 条漏洞
        </el-form-item>
        <el-form-item label="方式" required>
          <el-radio-group v-model="baselineMode">
            <el-radio value="existing">加入已有基线</el-radio>
            <el-radio value="create">新建基线并加入</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="baselineMode === 'existing'" label="目标基线" required>
          <el-select v-model="baselineForm.baselineId" filterable placeholder="选择生效中基线" style="width: 100%">
            <el-option
              v-for="b in baselineOptions"
              :key="b.id"
              :label="`${b.name}（${b.scopeType === 'APP_SYSTEM' ? '系统' : '系统模块'} · ${b.scopeName || b.scopeId}）`"
              :value="b.id"
            />
          </el-select>
        </el-form-item>
        <template v-else>
          <el-form-item label="基线名称" required>
            <el-input v-model="baselineForm.name" placeholder="基线名称" />
          </el-form-item>
          <el-form-item v-if="taskHasBoundScope" label="范围">
            <span>{{ taskScopeLabel }}</span>
          </el-form-item>
          <template v-else>
            <el-form-item label="范围类型" required>
              <el-select v-model="baselineForm.scopeType" style="width: 100%" @change="onBaselineScopeTypeChange">
                <el-option label="应用系统" value="APP_SYSTEM" />
                <el-option label="系统模块" value="APP_SUBSYSTEM" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="baselineForm.scopeType === 'APP_SYSTEM'" label="应用系统" required>
              <el-select v-model="baselineForm.scopeId" filterable placeholder="请选择应用系统" style="width: 100%">
                <el-option v-for="s in scopedSystems" :key="s.id" :label="s.name" :value="s.id" />
              </el-select>
            </el-form-item>
            <template v-else>
              <el-form-item label="应用系统" required>
                <el-select
                  v-model="baselineForm.parentSystemId"
                  filterable
                  clearable
                  placeholder="先选系统"
                  style="width: 100%"
                  @change="baselineForm.scopeId = undefined"
                >
                  <el-option v-for="s in scopedSystems" :key="s.id" :label="s.name" :value="s.id" />
                </el-select>
              </el-form-item>
              <el-form-item label="系统模块" required>
                <el-select v-model="baselineForm.scopeId" filterable placeholder="请选择系统模块" style="width: 100%">
                  <el-option v-for="s in baselineCreateSubsystems" :key="s.id" :label="s.name" :value="s.id" />
                </el-select>
              </el-form-item>
            </template>
          </template>
        </template>
        <el-form-item label="计划修复日">
          <el-date-picker v-model="baselineForm.planFixAt" type="date" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="计划说明">
          <el-input v-model="baselineForm.planNote" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="baselineDlg = false">取消</el-button>
        <el-button type="primary" :loading="baselineSaving" @click="submitAddToBaseline">加入</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="errorDlg" title="异常原因" width="560px" destroy-on-close>
      <p class="err-meta" v-if="errorTask">任务 #{{ errorTask.id }} · {{ errorTask.name }}</p>
      <el-input
        type="textarea"
        :rows="8"
        readonly
        :model-value="errorTask?.errorMessage || '暂无异常详情'"
      />
      <template #footer>
        <el-button
          v-if="errorTask && (canRerun(errorTask) || (canSyncPull(errorTask) && can('discovery.tasks.pull')))"
          type="warning"
          :loading="rerunningId === errorTask.id || syncPullingId === errorTask.id"
          @click="errorDlg = false; canRerun(errorTask!) ? openRerun(errorTask!) : openSyncPull(errorTask!)"
        >{{ canRerun(errorTask) ? '重新扫描' : '重新拉取' }}</el-button>
        <el-button type="primary" @click="errorDlg = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  batchDeleteScanTasks,
  getScanTaskDetail,
  listScanTasks,
  listToolInstances,
  rerunScanTask,
  saveDraftScanTask,
  syncPullScanTask,
  testRepoConnectivity,
  updateScanTask,
  type ScanTask,
  type ScanTaskDetail,
  type ScanTaskFinding,
  type ScanTaskPendingItem,
  type ToolInstance,
} from '@/api/discovery'
import {
  listAppSubsystems,
  listAppSubsystemVersions,
  listAppSystems,
  listProjects,
  type AppSubsystem,
  type AppSystem,
  type AssetVersion,
  type ProjectAsset,
} from '@/api/asset'
import { recalculateVpt } from '@/api/vuln'
import { listUsers, type SysUser } from '@/api/system'
import {
  addBaselineItemsBatch,
  createBaseline,
  listBaselines,
  type VulnBaseline,
} from '@/api/baseline'
import { createScanTaskReport, downloadExportReport } from '@/api/report'
import ExportFormatField from '@/components/report/ExportFormatField.vue'
import { Document, Download, EditPen, Notebook, RefreshRight, View } from '@element-plus/icons-vue'
import { usePermission } from '@/composables/usePermission'
import { useUserStore } from '@/stores/user'
import { projectInScope, subsystemInScope, systemInScope } from '@/utils/dataScope'
import { durationLabel, formatDateTime, formatDateTimeMs } from '@/utils/datetime'
import { severityLabel, SEVERITY_OPTIONS } from '@/utils/severity'

const { can, canAny } = usePermission()
const canContinue = computed(() => can('discovery.tasks.sync'))
const canRunScan = computed(() => can('discovery.tasks.sync') || can('discovery.sync.run') || can('discovery.tasks.edit'))
const canPullRow = computed(() => can('discovery.tasks.pull'))
const canExportRow = computed(() => canAny('discovery.tasks.export', 'discovery.tasks'))
const canEditTask = computed(() => can('discovery.tasks.edit') || can('discovery.tasks.sync'))
const opsColWidth = computed(() => {
  let n = 1
  if (canContinue.value) n += 1
  if (canRunScan.value) n += 1
  if (canPullRow.value) n += 1
  if (canExportRow.value) n += 1
  if (canEditTask.value) n += 1
  return 36 + n * 28
})
const user = useUserStore()
const route = useRoute()
const router = useRouter()
const dataScope = computed(() => user.me?.dataScope)

const rows = ref<ScanTask[]>([])
const tools = ref<ToolInstance[]>([])
const users = ref<SysUser[]>([])
const projects = ref<ProjectAsset[]>([])
const systems = ref<AppSystem[]>([])
const subsystems = ref<AppSubsystem[]>([])
const loading = ref(false)
const saving = ref(false)
const filtersExpanded = ref(false)
const total = ref(0)
const page = ref(0)
const size = ref(20)
const selectedIds = ref<number[]>([])
const exporting = ref(false)
const exportDlg = ref(false)
const exportFormats = ref<string[]>(['xlsx'])
const exportTargets = ref<number[]>([])
const exportingId = ref<number | null>(null)
const filters = reactive({
  keyword: '',
  status: '' as string,
  toolInstanceId: '' as string,
  createdBy: undefined as number | undefined,
  createdRange: null as [string, string] | null,
  projectAssetId: undefined as number | undefined,
  appSystemId: undefined as number | undefined,
  appSubsystemId: undefined as number | undefined,
  gateResult: '',
  gateFrom: '',
  gateTo: '',
  postureScope: false,
})

const editDlg = ref(false)
const editId = ref(0)
const editStatus = ref('')
const editForm = reactive({
  name: '',
  toolInstanceId: '',
  projectAssetId: undefined as number | undefined,
  appSystemId: undefined as number | undefined,
  appSubsystemId: undefined as number | undefined,
  appSubsystemVersionId: undefined as number | undefined,
  repoType: 'GIT',
  repoUrl: '',
  repoBranch: '',
  repoUsername: '',
  repoPassword: '',
})
const editIsDependencyTrack = computed(() => {
  const tool = tools.value.find((t) => t.code === editForm.toolInstanceId)
  return tool?.adapterCode === 'dependency-track'
})
const testingRepo = ref(false)
const editSubsystemVersions = ref<AssetVersion[]>([])
const editVersionLoading = ref(false)
const errorDlg = ref(false)
const errorTask = ref<ScanTask | null>(null)
const rerunningId = ref<number | null>(null)
const syncPullingId = ref<number | null>(null)
const vptSaving = ref(false)
const detailDlg = ref(false)
const detailLoading = ref(false)
const detail = ref<ScanTaskDetail | null>(null)
const detailTab = ref('pending')
const detailPage = ref(1)
const detailPageSize = ref(10)
const baselineDlg = ref(false)
const baselineSaving = ref(false)
const baselineMode = ref<'existing' | 'create'>('existing')
const baselineOptions = ref<VulnBaseline[]>([])
const baselineForm = reactive({
  baselineId: undefined as number | undefined,
  name: '',
  planFixAt: undefined as string | undefined,
  planNote: '',
  scopeType: 'APP_SYSTEM' as 'APP_SYSTEM' | 'APP_SUBSYSTEM',
  scopeId: undefined as number | undefined,
  parentSystemId: undefined as number | undefined,
})

const currentScanVulnIds = computed(() => {
  const ids = new Set<number>()
  for (const f of detail.value?.findings || []) {
    if (f.vulnerabilityId != null) ids.add(f.vulnerabilityId)
  }
  return [...ids]
})

const taskHasBoundScope = computed(() => {
  const t = detail.value?.task
  return !!(t?.appSubsystemId || t?.appSystemId)
})

const taskScopeLabel = computed(() => {
  const t = detail.value?.task
  if (!t) return '-'
  if (t.appSubsystemId) {
    return `系统模块 · ${t.appSubsystemName || '#' + t.appSubsystemId}`
  }
  if (t.appSystemId) {
    return `应用系统 · ${t.appSystemName || '#' + t.appSystemId}`
  }
  return '-'
})

const detailQuery = reactive({
  keyword: '',
  severity: '' as string,
  disposition: '' as string,
  ingestResult: '' as string,
})
const detailQueryApplied = reactive({
  keyword: '',
  severity: '' as string,
  disposition: '' as string,
  ingestResult: '' as string,
})

function matchSeverity(level?: string | null, want?: string) {
  if (!want) return true
  return (level || '').toUpperCase() === want.toUpperCase()
}

function matchDisposition(status?: string | null, want?: string) {
  if (!want) return true
  return (status || '').toUpperCase() === want.toUpperCase()
}

function matchKeyword(
  row: {
    id?: number
    vulnerabilityId?: number
    title?: string
    vendorVulnId?: string
    location?: string
    regulatoryNos?: string
  },
  kw: string,
) {
  if (!kw) return true
  const q = kw.trim().toLowerCase()
  if (!q) return true
  const id = row.id ?? row.vulnerabilityId
  return (
    (id != null && String(id).includes(q)) ||
    (row.title || '').toLowerCase().includes(q) ||
    (row.vendorVulnId || '').toLowerCase().includes(q) ||
    (row.location || '').toLowerCase().includes(q) ||
    (row.regulatoryNos || '').toLowerCase().includes(q)
  )
}

function filterPending(rows: ScanTaskPendingItem[]) {
  const q = detailQueryApplied
  return rows.filter(
    (r) =>
      matchKeyword(r, q.keyword) &&
      matchSeverity(r.severityLevel, q.severity) &&
      matchDisposition(r.dispositionStatus, q.disposition),
  )
}

function filterFindings(rows: ScanTaskFinding[]) {
  const q = detailQueryApplied
  return rows.filter((r) => {
    if (!matchKeyword({ ...r, id: r.vulnerabilityId }, q.keyword)) return false
    if (!matchSeverity(r.severityLevel, q.severity)) return false
    if (!matchDisposition(r.dispositionStatus, q.disposition)) return false
    if (q.ingestResult && (r.ingestResult || '').toUpperCase() !== q.ingestResult.toUpperCase()) return false
    return true
  })
}

const filteredPending = computed(() => filterPending(detail.value?.pendingTrack || []))
const filteredBaselineHits = computed(() => filterPending(detail.value?.baselineHits || []))
const filteredWhitelistHits = computed(() => filterPending(detail.value?.whitelistHits || []))
const filteredRegulatoryHits = computed(() => filterPending(detail.value?.regulatoryHits || []))
const filteredFindings = computed(() => filterFindings(detail.value?.findings || []))
const filteredAllFindings = computed(() => filterFindings(detail.value?.allFindings || []))

function pageSlice<T>(rows: T[]) {
  const start = (detailPage.value - 1) * detailPageSize.value
  return rows.slice(start, start + detailPageSize.value)
}

const pagedPending = computed(() => pageSlice(filteredPending.value))
const pagedBaselineHits = computed(() => pageSlice(filteredBaselineHits.value))
const pagedWhitelistHits = computed(() => pageSlice(filteredWhitelistHits.value))
const pagedRegulatoryHits = computed(() => pageSlice(filteredRegulatoryHits.value))
const pagedFindings = computed(() => pageSlice(filteredFindings.value))
const pagedAllFindings = computed(() => pageSlice(filteredAllFindings.value))

function applyDetailQuery() {
  detailQueryApplied.keyword = detailQuery.keyword
  detailQueryApplied.severity = detailQuery.severity
  detailQueryApplied.disposition = detailQuery.disposition
  detailQueryApplied.ingestResult = detailQuery.ingestResult
  detailPage.value = 1
}

function resetDetailQuery() {
  detailQuery.keyword = ''
  detailQuery.severity = ''
  detailQuery.disposition = ''
  detailQuery.ingestResult = ''
  applyDetailQuery()
}

function onDetailTabChange() {
  detailPage.value = 1
}

function onDetailPage(p: number) {
  detailPage.value = p
}

function onDetailPageSize(s: number) {
  detailPageSize.value = s
  detailPage.value = 1
}

const scopedProjects = computed(() =>
  projects.value.filter((p) => projectInScope(dataScope.value, p, systems.value)),
)
const scopedSystems = computed(() =>
  systems.value.filter((s) => systemInScope(dataScope.value, s)),
)
const scopedSubsystems = computed(() => {
  const byId = new Map(systems.value.map((s) => [s.id, s]))
  return subsystems.value.filter((s) =>
    subsystemInScope(dataScope.value, s, byId.get(s.appSystemId)),
  )
})

const baselineCreateSubsystems = computed(() => {
  const list = scopedSubsystems.value
  if (!baselineForm.parentSystemId) return list
  return list.filter((s) => s.appSystemId === baselineForm.parentSystemId)
})

function onBaselineScopeTypeChange() {
  baselineForm.scopeId = undefined
  baselineForm.parentSystemId = undefined
}

const filteredSystems = computed(() => {
  if (!filters.projectAssetId) return scopedSystems.value
  const project = projects.value.find((p) => p.id === filters.projectAssetId)
  const ids = project?.appSystemIds
  if (!ids?.length) return scopedSystems.value
  const set = new Set(ids)
  return scopedSystems.value.filter((s) => set.has(s.id))
})

const filteredSubsystems = computed(() => {
  const list = scopedSubsystems.value
  if (!filters.appSystemId) return list
  return list.filter((s) => s.appSystemId === filters.appSystemId)
})

const editFilteredSystems = computed(() => {
  if (!editForm.projectAssetId) return scopedSystems.value
  const project = projects.value.find((p) => p.id === editForm.projectAssetId)
  const ids = project?.appSystemIds
  if (!ids?.length) return scopedSystems.value
  const set = new Set(ids)
  return scopedSystems.value.filter((s) => set.has(s.id))
})

const editFilteredSubsystems = computed(() => {
  const list = scopedSubsystems.value
  if (!editForm.appSystemId) return list
  return list.filter((s) => s.appSystemId === editForm.appSystemId)
})

function onProjectChange() {
  filters.appSystemId = undefined
  filters.appSubsystemId = undefined
}

function onSystemChange() {
  filters.appSubsystemId = undefined
}

function onEditProjectChange() {
  editForm.appSystemId = undefined
  editForm.appSubsystemId = undefined
  editForm.appSubsystemVersionId = undefined
  editSubsystemVersions.value = []
}

function onEditSystemChange() {
  editForm.appSubsystemId = undefined
  editForm.appSubsystemVersionId = undefined
  editSubsystemVersions.value = []
}

async function onEditSubsystemChange() {
  editForm.appSubsystemVersionId = undefined
  editSubsystemVersions.value = []
  const sid = editForm.appSubsystemId
  if (!sid) return
  editVersionLoading.value = true
  try {
    const { data } = await listAppSubsystemVersions(sid)
    editSubsystemVersions.value = data || []
    const latest = editSubsystemVersions.value.find((v) => v.latest)
    if (latest) {
      editForm.appSubsystemVersionId = latest.id
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    editVersionLoading.value = false
  }
}

async function loadEditSubsystemVersions(subsystemId?: number, preferredVersionId?: number) {
  editSubsystemVersions.value = []
  if (!subsystemId) return
  editVersionLoading.value = true
  try {
    const { data } = await listAppSubsystemVersions(subsystemId)
    editSubsystemVersions.value = data || []
    if (preferredVersionId && editSubsystemVersions.value.some((v) => v.id === preferredVersionId)) {
      editForm.appSubsystemVersionId = preferredVersionId
    } else {
      const latest = editSubsystemVersions.value.find((v) => v.latest)
      editForm.appSubsystemVersionId = latest?.id
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    editVersionLoading.value = false
  }
}

function statusLabel(status?: string) {
  const s = (status || '').toUpperCase()
  if (s === 'DRAFT') return '暂存'
  if (['PENDING', 'QUEUED', 'WAITING', 'CREATED'].includes(s)) return '待开始'
  if (['RUNNING', 'IN_PROGRESS', 'PROCESSING'].includes(s)) return '进行中'
  if (['COMPLETED', 'SUCCESS', 'DONE'].includes(s)) return '已完成'
  if (['FAILED', 'ERROR', 'EXCEPTION'].includes(s)) return '异常'
  return status || '-'
}

function statusTagType(status?: string): 'info' | 'warning' | 'success' | 'danger' {
  const label = statusLabel(status)
  if (label === '暂存') return 'info'
  if (label === '待开始') return 'info'
  if (label === '进行中') return 'warning'
  if (label === '已完成') return 'success'
  if (label === '异常') return 'danger'
  return 'info'
}

function isFailed(status?: string) {
  return statusLabel(status) === '异常'
}

function isRunning(status?: string) {
  return statusLabel(status) === '进行中'
}

function isDraft(status?: string) {
  return (status || '').toUpperCase() === 'DRAFT'
}

function canRerun(row: ScanTask) {
  if (isRunning(row.status)) return false
  return !!(row.toolInstanceId && String(row.toolInstanceId).trim() && row.repoUrl && String(row.repoUrl).trim())
}

function canSyncPull(row: ScanTask) {
  if (isRunning(row.status) || isDraft(row.status)) return false
  if (!row.toolInstanceId) return false
  const tool = tools.value.find((t) => t.code === row.toolInstanceId)
  if (tool?.adapterCode === 'dependency-track') {
    return !!row.appSubsystemId
  }
  return !!(row.sonarProjectKey && String(row.sonarProjectKey).trim())
}

function continueDraft(row: ScanTask) {
  router.push({ path: '/discovery/sync', query: { draftId: String(row.id) } })
}

function continueTip(row: ScanTask) {
  return isDraft(row.status) ? '继续填写' : '当前状态不能继续填写'
}

function runTip(row: ScanTask) {
  if (canRerun(row)) return isDraft(row.status) ? '执行' : '重新扫描'
  return isDraft(row.status) ? '当前状态不能执行' : '当前状态不能重新扫描'
}

function pullEnabled(row: ScanTask) {
  if (canRerun(row) && canRunScan.value) return false
  return canSyncPull(row)
}

function pullTip(row: ScanTask) {
  return pullEnabled(row) ? '重新拉取' : '当前状态不能重新拉取'
}

function dispositionLabel(code?: string) {
  const s = (code || '').toUpperCase()
  if (s === 'PENDING') return '未处置'
  if (s === 'IN_PROGRESS') return '处置中'
  if (s === 'CLOSED') return '已关闭'
  if (s === 'FALSE_POSITIVE') return '误报'
  if (s === 'ACCEPTED') return '已接受'
  return code || '-'
}

function ingestResultLabel(code?: string) {
  const s = (code || '').toUpperCase()
  if (s === 'INSERTED') return '新增'
  if (s === 'UPDATED') return '更新'
  if (s === 'SKIPPED_EXISTING') return '跳过已有'
  if (s === 'REJECTED') return '拒绝'
  return code || '-'
}

async function openDetail(row: ScanTask) {
  detailDlg.value = true
  detailLoading.value = true
  detail.value = null
  detailTab.value = 'pending'
  resetDetailQuery()
  detailPageSize.value = 10
  try {
    const { data } = await getScanTaskDetail(row.id)
    detail.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
    detailDlg.value = false
  } finally {
    detailLoading.value = false
  }
}

function queryTaskId() {
  const raw = route.query.taskId
  const s = Array.isArray(raw) ? raw[0] : raw
  const n = Number(s)
  return Number.isFinite(n) && n > 0 ? n : null
}

async function openTaskFromQuery() {
  const id = queryTaskId()
  if (!id) return
  if (detailDlg.value && detail.value?.task?.id === id) return
  await openDetail({ id } as ScanTask)
}

async function reloadDetail() {
  if (!detail.value?.task?.id) return
  try {
    const { data } = await getScanTaskDetail(detail.value.task.id)
    detail.value = data
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openAddToBaseline() {
  if (!detail.value) return
  const ids = currentScanVulnIds.value
  if (!ids.length) {
    ElMessage.warning('本次扫描无可加入基线的漏洞')
    return
  }
  baselineForm.baselineId = undefined
  baselineForm.name = `${detail.value.task.name || '扫描任务'}-基线`
  baselineForm.planFixAt = undefined
  baselineForm.planNote = ''
  baselineForm.scopeType = 'APP_SYSTEM'
  baselineForm.scopeId = undefined
  baselineForm.parentSystemId = undefined
  try {
    const { data } = await listBaselines({ status: 'ACTIVE', size: 100 })
    baselineOptions.value = data.content || []
    const task = detail.value.task
    // 优先选与任务范围一致的基线
    const matched = baselineOptions.value.find((b) => {
      if (task.appSubsystemId && b.scopeType === 'APP_SUBSYSTEM' && b.scopeId === task.appSubsystemId) {
        return true
      }
      if (
        !task.appSubsystemId &&
        task.appSystemId &&
        b.scopeType === 'APP_SYSTEM' &&
        b.scopeId === task.appSystemId
      ) {
        return true
      }
      return false
    })
    if (matched) {
      baselineMode.value = 'existing'
      baselineForm.baselineId = matched.id
    } else if (baselineOptions.value.length) {
      baselineMode.value = 'existing'
    } else {
      // 没有生效中基线也打开新建。任务未绑系统时，范围在弹窗里选，不在这里拦住。
      baselineMode.value = 'create'
    }
    baselineDlg.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function submitAddToBaseline() {
  if (!detail.value) return
  const vulnIds = currentScanVulnIds.value
  if (!vulnIds.length) {
    ElMessage.warning('本次扫描无可加入基线的漏洞')
    return
  }
  const task = detail.value.task
  let scopeType: 'APP_SYSTEM' | 'APP_SUBSYSTEM' | undefined
  let scopeId: number | undefined
  if (baselineMode.value === 'create') {
    if (!baselineForm.name.trim()) {
      ElMessage.warning('请填写基线名称')
      return
    }
    // 已绑模块或系统时沿用任务范围，不回写任务；都没有时用弹窗所选范围。
    if (task.appSubsystemId) {
      scopeType = 'APP_SUBSYSTEM'
      scopeId = task.appSubsystemId
    } else if (task.appSystemId) {
      scopeType = 'APP_SYSTEM'
      scopeId = task.appSystemId
    } else {
      scopeType = baselineForm.scopeType
      scopeId = baselineForm.scopeId
      if (!scopeId) {
        ElMessage.warning(scopeType === 'APP_SYSTEM' ? '请选择应用系统' : '请选择系统模块')
        return
      }
    }
  } else if (!baselineForm.baselineId) {
    ElMessage.warning('请选择基线')
    return
  }
  baselineSaving.value = true
  try {
    let baselineId = baselineForm.baselineId
    if (baselineMode.value === 'create') {
      const { data: created } = await createBaseline({
        name: baselineForm.name.trim(),
        scopeType: scopeType!,
        scopeId: scopeId!,
        sourceScanTaskId: task.id,
        description: `由扫描任务 #${task.id} 创建`,
      })
      baselineId = created.id
    }
    const { data } = await addBaselineItemsBatch(baselineId!, {
      vulnerabilityIds: vulnIds,
      planFixAt: baselineForm.planFixAt || undefined,
      planNote: baselineForm.planNote || undefined,
    })
    ElMessage.success(`已加入 ${data.added} 条，跳过 ${data.skipped} 条`)
    baselineDlg.value = false
    await reloadDetail()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    baselineSaving.value = false
  }
}

function showError(row: ScanTask) {
  errorTask.value = row
  errorDlg.value = true
}

function showGate(row: ScanTask) {
  ElMessageBox.alert(formatGateReason(row) || '门禁不通过', '门禁结论', { type: 'warning' })
}

function formatGateReason(row: {
  gatePolicyName?: string | null
  gatePolicyNames?: string[] | null
  gateReason?: string | null
}) {
  const reason = (row.gateReason || '').trim()
  if (reason.includes('策略「')) {
    return reason
  }
  const names = (row.gatePolicyNames && row.gatePolicyNames.length
    ? row.gatePolicyNames
    : row.gatePolicyName
      ? [row.gatePolicyName]
      : []
  ).map((n) => n.trim()).filter(Boolean)
  if (names.length && reason) {
    const missing = names.filter((n) => !reason.includes(n))
    if (missing.length) {
      return missing.map((n) => `策略「${n}」`).join('、') + '：' + reason
    }
  }
  if (names.length && !reason) {
    return `命中策略「${names.join('、')}」`
  }
  return reason
}

function onSelect(sel: ScanTask[]) {
  selectedIds.value = sel.map((r) => r.id)
}

async function load() {
  loading.value = true
  try {
    const { data } = await listScanTasks({
      page: page.value,
      size: size.value,
      keyword: filters.keyword || undefined,
      status: filters.status || undefined,
      toolInstanceId: filters.toolInstanceId || undefined,
      createdBy: filters.createdBy,
      projectAssetId: filters.projectAssetId,
      appSystemId: filters.appSystemId,
      appSubsystemId: filters.appSubsystemId,
      createdFrom: filters.createdRange?.[0],
      createdTo: filters.createdRange?.[1],
      gateResult: filters.gateResult || undefined,
      gateFrom: filters.gateFrom || undefined,
      gateTo: filters.gateTo || undefined,
      postureScope: filters.postureScope || undefined,
    })
    rows.value = data.content || []
    total.value = data.totalElements || 0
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
  filters.keyword = ''
  filters.status = ''
  filters.toolInstanceId = ''
  filters.createdBy = undefined
  filters.createdRange = null
  filters.projectAssetId = undefined
  filters.appSystemId = undefined
  filters.appSubsystemId = undefined
  filters.gateResult = ''
  filters.gateFrom = ''
  filters.gateTo = ''
  filters.postureScope = false
  if (route.query.gateResult) {
    router.replace({ path: route.path })
  }
  search()
}

function onPage(p: number) {
  page.value = Math.max(p - 1, 0)
  load()
}

function onSize(s: number) {
  size.value = s
  page.value = 0
  load()
}

function openEdit(row: ScanTask) {
  if (isRunning(row.status)) {
    ElMessage.warning('任务执行中，无法编辑')
    return
  }
  editId.value = row.id
  editStatus.value = row.status || ''
  editForm.name = row.name || ''
  editForm.toolInstanceId = row.toolInstanceId || ''
  editForm.projectAssetId = row.projectAssetId
  editForm.appSystemId = row.appSystemId
  editForm.appSubsystemId = row.appSubsystemId
  editForm.appSubsystemVersionId = row.appSubsystemVersionId
  editForm.repoType = (row.repoType || 'GIT').toUpperCase() === 'SVN' ? 'SVN' : 'GIT'
  editForm.repoUrl = row.repoUrl || ''
  editForm.repoBranch = row.repoBranch || ''
  applyEditCredsFromInstance()
  if (row.repoUsername) {
    editForm.repoUsername = row.repoUsername
  }
  if (row.hasRepoPassword) {
    editForm.repoPassword = '******'
  }
  editDlg.value = true
  void loadEditSubsystemVersions(row.appSubsystemId, row.appSubsystemVersionId)
}

function applyEditCredsFromInstance() {
  const tool = tools.value.find((t) => t.code === editForm.toolInstanceId)
  const auth = tool?.authConfig || {}
  editForm.repoUsername = auth.repoUsername != null ? String(auth.repoUsername) : ''
  const pwd = auth.repoPassword
  editForm.repoPassword = pwd != null && String(pwd) !== '' ? String(pwd) : ''
}

async function runEditRepoTest() {
  if (!editForm.toolInstanceId) {
    ElMessage.warning('请选择工具实例')
    return
  }
  if (!editForm.repoUrl.trim()) {
    ElMessage.warning('请填写 Git 或 SVN 仓库地址')
    return
  }
  testingRepo.value = true
  try {
    const cfg: Record<string, string> = {
      repoType: editForm.repoType,
      repoUrl: editForm.repoUrl.trim(),
    }
    if (editForm.repoBranch.trim()) cfg.branch = editForm.repoBranch.trim()
    if (editForm.repoUsername.trim()) cfg.username = editForm.repoUsername.trim()
    if (editForm.repoPassword && editForm.repoPassword !== '******') cfg.password = editForm.repoPassword
    const { data } = await testRepoConnectivity({
      toolInstanceCode: editForm.toolInstanceId,
      taskConfig: cfg,
    })
    ElMessage.success(data.message || '仓库连通成功')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    testingRepo.value = false
  }
}

async function saveEdit() {
  const draft = isDraft(editStatus.value)
  if (!draft && !editForm.name.trim()) {
    ElMessage.warning('请填写任务名称')
    return
  }
  if (!draft && !editForm.toolInstanceId) {
    ElMessage.warning('请选择工具实例')
    return
  }
  saving.value = true
  try {
    const body = {
      name: editForm.name.trim() || (draft ? '未命名草稿' : editForm.name.trim()),
      toolInstanceId: editForm.toolInstanceId || null,
      projectAssetId: editForm.projectAssetId ?? null,
      appSystemId: editForm.appSystemId ?? null,
      appSubsystemId: editForm.appSubsystemId ?? null,
      appSubsystemVersionId: editForm.appSubsystemVersionId ?? null,
      repoType: editForm.repoType,
      repoUrl: editForm.repoUrl.trim() || null,
      repoBranch: editForm.repoBranch.trim() || null,
      repoUsername: editForm.repoUsername.trim() || null,
      repoPassword: editForm.repoPassword,
    }
    if (draft) {
      await saveDraftScanTask({ id: editId.value, ...body })
    } else {
      await updateScanTask(editId.value, {
        ...body,
        toolInstanceId: editForm.toolInstanceId,
      })
    }
    ElMessage.success('已暂存并关闭')
    editDlg.value = false
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function openRerun(row: ScanTask) {
  if (!canRerun(row)) {
    ElMessage.warning('无法重新扫描')
    return
  }
  rerunningId.value = row.id
  try {
    await rerunScanTask(row.id)
    ElMessage.success('已提交重新扫描')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    rerunningId.value = null
  }
}

async function recalcTask() {
  if (!detail.value?.task?.id) return
  vptSaving.value = true
  try {
    const { data } = await recalculateVpt({ scope: 'TASK', id: detail.value.task.id })
    ElMessage.success(`已提交计算 #${data.runId}`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    vptSaving.value = false
  }
}

async function openSyncPull(row: ScanTask) {
  if (!canSyncPull(row)) {
    ElMessage.warning('无法拉取同步')
    return
  }
  syncPullingId.value = row.id
  try {
    const { data } = await syncPullScanTask(row.id)
    const inserted = data.inserted ?? 0
    const updated = data.updated ?? 0
    ElMessage.success(`拉取完成：新增 ${inserted}，更新 ${updated}`)
    await load()
    if (detailDlg.value && detail.value?.task?.id === row.id) {
      await reloadDetail()
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    syncPullingId.value = null
  }
}

async function exportTask(row: ScanTask) {
  openExport([row.id])
}

function openExport(ids: number[]) {
  if (!ids.length) {
    ElMessage.warning('请先勾选任务')
    return
  }
  exportTargets.value = ids.slice()
  exportFormats.value = ['xlsx']
  exportDlg.value = true
}

async function confirmExport() {
  if (!exportFormats.value.length) {
    ElMessage.warning('请至少选择一种导出格式')
    return
  }
  const ids = exportTargets.value.slice()
  const formats = exportFormats.value.slice()
  if (ids.length > 1) {
    try {
      await ElMessageBox.confirm(
        `将导出 ${ids.length} 份，浏览器可能拦截多次下载。`,
        '导出报告',
        { type: 'warning' },
      )
    } catch {
      return
    }
  }
  exportDlg.value = false
  exporting.value = true
  let ok = 0
  try {
    for (const id of ids) {
      exportingId.value = id
      const { data } = await createScanTaskReport(id, formats)
      await downloadExportReport(data.id, data.downloadName)
      ok += 1
    }
    ElMessage.success(ok === 1 ? '已生成报告' : `已生成 ${ok} 份报告`)
  } catch (e) {
    if (ok) {
      ElMessage.warning(`已生成 ${ok} 份，后续失败：${(e as Error).message}`)
    } else {
      ElMessage.error((e as Error).message)
    }
  } finally {
    exporting.value = false
    exportingId.value = null
  }
}

async function exportSelected() {
  openExport(selectedIds.value.slice())
}

async function batchDelete() {
  if (!selectedIds.value.length) return
  await ElMessageBox.confirm(`批量删除已选 ${selectedIds.value.length} 条任务？`, '确认删除', {
    type: 'warning',
  })
  try {
    const { data } = await batchDeleteScanTasks(selectedIds.value)
    ElMessage.success(`已删除 ${data.deleted} 条`)
    selectedIds.value = []
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(async () => {
  const q = route.query
  if (typeof q.gateResult === 'string') filters.gateResult = q.gateResult
  if (typeof q.gateFrom === 'string') filters.gateFrom = q.gateFrom
  if (typeof q.gateTo === 'string') filters.gateTo = q.gateTo
  if (q.postureScope === '1') filters.postureScope = true
  if (typeof q.projectAssetId === 'string' && q.projectAssetId) filters.projectAssetId = Number(q.projectAssetId)
  try {
    const [t, u, p, s, sub] = await Promise.all([
      listToolInstances(),
      listUsers(),
      listProjects(),
      listAppSystems(),
      listAppSubsystems(),
    ])
    tools.value = (t.data || []).filter((x) => x.status !== 'DISABLED')
    users.value = u.data || []
    projects.value = p.data || []
    systems.value = s.data || []
    subsystems.value = sub.data || []
  } catch {
    /* ignore */
  }
  await load()
  await openTaskFromQuery()
})

watch(() => route.query.taskId, () => {
  void openTaskFromQuery()
})
</script>

<style scoped>
.gate-hint {
  margin: 0 0 12px;
  color: var(--muted);
  font-size: 13px;
}
.toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.filter-form :deep(.el-form-item) {
  margin-bottom: 0;
}
.filter-row {
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) repeat(3, minmax(0, 1fr)) auto;
  gap: 8px 12px;
  align-items: center;
}
.filter-row-extra {
  margin-top: 10px;
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.filter-ctl {
  width: 100%;
}
.filter-actions {
  display: flex;
  gap: 4px;
  align-items: center;
  flex-wrap: nowrap;
  white-space: nowrap;
}
.expand-icon {
  margin-left: 2px;
  font-size: 10px;
}
.selection-bar {
  margin-bottom: 10px;
  font-size: 13px;
  color: var(--el-color-primary);
}
.pager {
  margin-top: 14px;
  display: flex;
  justify-content: flex-end;
}
.status-click {
  cursor: pointer;
}
.status-click:hover {
  opacity: 0.85;
}
.muted {
  color: var(--el-text-color-placeholder);
}
.err-meta {
  margin: 0 0 10px;
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.edit-hint {
  margin: 4px 0 0 110px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--el-text-color-secondary);
}
.task-table :deep(.el-table__cell) {
  overflow: hidden;
}
.task-table :deep(.cell) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.row-ops {
  display: inline-flex;
  align-items: center;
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
.detail-desc {
  margin-bottom: 12px;
}
.detail-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}
.detail-query {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.detail-pager {
  display: flex;
  justify-content: flex-end;
  margin-top: 10px;
}
.detail-empty {
  margin: 12px 0 0;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.detail-drawer-body {
  min-height: 200px;
}
.detail-drawer-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}
:deep(.detail-drawer .el-drawer__body) {
  padding-top: 8px;
}
@media (max-width: 1200px) {
  .filter-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .filter-actions {
    grid-column: 1 / -1;
  }
  .filter-row-extra {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
