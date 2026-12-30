package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnDispositionHistory;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.domain.Workflow;
import com.vuln.platform.domain.WorkflowVersion;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.repository.VulnDispositionHistoryRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.repository.WorkflowRepository;
import com.vuln.platform.repository.WorkflowVersionRepository;
import com.vuln.platform.web.dto.VulnBatchDispositionRequest;
import com.vuln.platform.web.dto.VulnCreateRequest;
import com.vuln.platform.web.dto.VulnDispositionRequest;
import com.vuln.platform.web.dto.VulnUpdateRequest;
import jakarta.persistence.EntityManager;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
public class VulnManagementService {

    public static final String VULN_NOT_FOUND = "漏洞不存在或无权查看";
    private static final Set<String> ALLOWED_STATUS = Set.of(
            "PENDING", "IN_PROGRESS", "FIXED", "CLOSED", "FALSE_POSITIVE", "ACCEPTED");
    private static final Set<String> INTEL_STATUS = Set.of("PUBLIC", "FIXED", "HAS_POC", "IN_THE_WILD");
    private static final Set<String> DEPENDENCY_SCOPE = Set.of("DIRECT", "TRANSITIVE");
    private static final Pattern CVSS_AV = Pattern.compile("(?i)\\bAV:([NALP])\\b");

    private final VulnerabilityRepository vulnerabilityRepository;
    private final DataScopeService dataScopeService;
    private final SourceTypeRepository sourceTypeRepository;
    private final SysUserRepository sysUserRepository;
    private final VulnCountCache vulnCountCache;
    private final EntityManager entityManager;
    private final VulnDispositionHistoryRepository dispositionHistoryRepository;
    private final WorkflowRepository workflowRepository;
    private final WorkflowVersionRepository workflowVersionRepository;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<WorkOrderService> workOrderServiceProvider;
    private final ObjectProvider<VulnBaselineService> baselineServiceProvider;
    private final ObjectProvider<VulnWhitelistService> whitelistServiceProvider;
    private final ObjectProvider<RegulatoryVulnService> regulatoryVulnServiceProvider;
    private final VulnOrgAttributionService vulnOrgAttributionService;
    private final MenuPermissionService menuPermissionService;
    private final VulnDuplicateGuard vulnDuplicateGuard;
    private final VulnFieldDefService vulnFieldDefService;
    private final VulnTagService vulnTagService;

    @Transactional
    public Vulnerability create(VulnCreateRequest req, SysUser creator) {
        menuPermissionService.requireAny(creator, "vuln.list.create");
        return create(req, creator, "manual", "manual-" + System.currentTimeMillis());
    }

    @Transactional
    public Vulnerability create(VulnCreateRequest req, SysUser creator, String toolInstanceId, String externalId) {
        OffsetDateTime now = OffsetDateTime.now();
        VulnDuplicateGuard.FieldSnapshot fields = VulnDuplicateGuard.FieldSnapshot.of(
                blankToNull(externalId),
                blankToNull(req.getVendorVulnId()),
                blankToNull(req.getCveId()),
                req.getTitle() == null ? null : req.getTitle().trim(),
                null,
                null,
                null,
                null,
                blankToNull(toolInstanceId));
        Optional<VulnDuplicateGuard.Hit> dup = vulnDuplicateGuard.findHit(
                null,
                req.getAppSubsystemId(),
                req.getAppSystemId(),
                req.getProjectAssetId(),
                fields,
                null);
        if (dup.isEmpty()) {
            dup = vulnDuplicateGuard.findSameBusinessKey(
                    req.getAppSubsystemId(),
                    null,
                    blankToNull(externalId),
                    blankToNull(req.getCveId()),
                    null).map(existing -> new VulnDuplicateGuard.Hit(null, existing));
        }
        if (dup.isPresent()) {
            Vulnerability existing = dup.get().existing();
            if (VulnDuplicateGuard.isClosedLike(existing)) {
                applyCreateFields(existing, req, toolInstanceId, externalId, false);
                return attachScaMeta(reopenClosedOnRediscovery(
                        existing, creator, "再次导入命中已关闭漏洞，自动重开为未处置"));
            }
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "同系统模块且同版本下业务键已存在，不允许重复添加（漏洞 #" + existing.getId() + "）");
        }
        Vulnerability vuln = new Vulnerability();
        applyCreateFields(vuln, req, toolInstanceId, externalId, true);
        Long creatorOrg = creator != null ? creator.getOrgUnitId() : null;
        vulnOrgAttributionService.applyOrgSnapshot(vuln, creatorOrg);
        vuln.setDispositionStatus("PENDING");
        vuln.setDiscoveredAt(now);
        vuln.setCreatedAt(now);
        vuln.setUpdatedAt(now);
        vuln.setFalsePositiveMark(false);
        vuln.setRiskAcceptedMark(false);
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        appendHistory(saved, null, "PENDING", "CREATE", "录入漏洞", null, creator, null);
        matchRegulatory(saved);
        vulnCountCache.invalidate();
        return attachScaMeta(saved);
    }

    /**
     * 已关闭漏洞再次被导入/同步发现时：重开为未处置，清空关闭时间与标记，刷新发现/更新时间。
     *
     * @return 重开后的漏洞；若并非关闭态则原样返回
     */
    @Transactional
    public Vulnerability reopenClosedOnRediscovery(Vulnerability vuln, SysUser operator, String remark) {
        if (vuln == null || !VulnDuplicateGuard.isClosedLike(vuln)) {
            return vuln;
        }
        String from = vuln.getDispositionStatus();
        OffsetDateTime now = OffsetDateTime.now();
        vuln.setDispositionStatus("PENDING");
        vuln.setClosedAt(null);
        vuln.setFalsePositiveMark(false);
        vuln.setRiskAcceptedMark(false);
        vuln.setDiscoveredAt(now);
        vuln.setUpdatedAt(now);
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        appendHistory(
                saved,
                from,
                "PENDING",
                "REOPEN_ON_IMPORT",
                "再次导入重新打开",
                blankToNull(remark),
                operator,
                null);
        vulnCountCache.invalidate();
        VulnWhitelistService wl = whitelistServiceProvider.getIfAvailable();
        if (wl != null) {
            wl.evaluateAndApply(saved);
        }
        return saved;
    }
    @Transactional
    public Vulnerability autoCloseOnAbsent(Vulnerability vuln, Long scanTaskId, List<String> matchFields) {
        if (vuln == null || VulnDuplicateGuard.isClosedLike(vuln)) {
            return vuln;
        }
        String from = vuln.getDispositionStatus();
        OffsetDateTime now = OffsetDateTime.now();
        vuln.setDispositionStatus("CLOSED");
        vuln.setClosedAt(now);
        vuln.setUpdatedAt(now);
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        String fields = matchFields == null || matchFields.isEmpty()
                ? "external_id"
                : String.join(",", matchFields);
        String remark = "扫描任务 #" + scanTaskId + " 本次未再上报（匹配字段：" + fields + "），自动关闭";
        appendHistory(
                saved,
                from,
                "CLOSED",
                "AUTO_CLOSE_ON_ABSENT",
                "同步未再上报自动关闭",
                remark,
                null,
                null);
        vulnCountCache.invalidate();
        return saved;
    }

    private void applyCreateFields(Vulnerability vuln,
                                   VulnCreateRequest req,
                                   String toolInstanceId,
                                   String externalId,
                                   boolean setSourceIdentity) {
        vuln.setTitle(req.getTitle().trim());
        vuln.setSeverityLevel(req.getSeverityLevel().trim().toUpperCase());
        vuln.setVendorVulnId(blankToNull(req.getVendorVulnId()));
        vuln.setCveId(blankToNull(req.getCveId()));
        vuln.setVulnType(blankToNull(req.getVulnType()));
        vuln.setLocation(blankToNull(req.getLocation()));
        vuln.setProjectAssetId(req.getProjectAssetId());
        vuln.setAppSystemId(req.getAppSystemId());
        vuln.setAppSubsystemId(req.getAppSubsystemId());
        vuln.setDescription(blankToNull(req.getDescription()));
        vuln.setImpact(blankToNull(req.getImpact()));
        vuln.setRemediation(blankToNull(req.getRemediation()));
        vuln.setEvidence(blankToNull(req.getEvidence()));
        vuln.setReferencesText(blankToNull(req.getReferencesText()));
        vuln.setCweId(blankToNull(req.getCweId()));
        vuln.setCvssScore(req.getCvssScore());
        vuln.setCvssVector(blankToNull(req.getCvssVector()));
        vuln.setProtocol(blankToNull(req.getProtocol()));
        vuln.setRequestMethod(blankToNull(req.getRequestMethod()));
        vuln.setPort(req.getPort());
        applyScaFieldsFromRequest(vuln, req.getGhsaId(), req.getOsvId(), req.getPublishedAt(),
                req.getVulnIntelStatus(), req.getComponentName(), req.getAffectedVersionRange(),
                req.getFixedVersion(), req.getCpe(), req.getDependencyScope(), req.getAttackVector(),
                req.getAffectedComponent(), req.getCvssVector());
        if (req.getSourceTypeId() != null) {
            vuln.setSourceTypeId(req.getSourceTypeId());
        } else if (vuln.getSourceTypeId() == null) {
            vuln.setSourceTypeId(sourceTypeRepository.findByCode("PENTEST").map(SourceType::getId).orElse(null));
        }
        if (setSourceIdentity || blankToNull(vuln.getToolInstanceId()) == null) {
            vuln.setToolInstanceId(blankToNull(toolInstanceId) != null ? toolInstanceId.trim() : "manual");
        }
        if (setSourceIdentity || blankToNull(vuln.getExternalId()) == null) {
            vuln.setExternalId(blankToNull(externalId) != null ? externalId.trim() : ("manual-" + System.currentTimeMillis()));
        }
        applyCatalogCustomFields(vuln, req.getCustomFields(), false);
    }

    @Transactional
    public VulnUpdateResult updateBasic(Long id, VulnUpdateRequest req, SysUser user) {
        Vulnerability vuln = requireVisible(id, user);
        List<String> changes = new ArrayList<>();
        trackChange(changes, "标题", vuln.getTitle(), req.getTitle().trim());
        trackChange(changes, "严重级别", vuln.getSeverityLevel(), req.getSeverityLevel().trim().toUpperCase());
        trackChange(changes, "第三方编号", vuln.getVendorVulnId(), blankToNull(req.getVendorVulnId()));
        trackChange(changes, "CVE", vuln.getCveId(), blankToNull(req.getCveId()));
        trackChange(changes, "漏洞类型", vuln.getVulnType(), blankToNull(req.getVulnType()));
        trackChange(changes, "发现位置", vuln.getLocation(), blankToNull(req.getLocation()));
        trackChange(changes, "项目资产", str(vuln.getProjectAssetId()), str(req.getProjectAssetId()));
        trackChange(changes, "应用系统", str(vuln.getAppSystemId()), str(req.getAppSystemId()));
        trackChange(changes, "系统模块", str(vuln.getAppSubsystemId()), str(req.getAppSubsystemId()));
        trackChange(changes, "漏洞描述", vuln.getDescription(), blankToNull(req.getDescription()));
        trackChange(changes, "影响分析", vuln.getImpact(), blankToNull(req.getImpact()));
        trackChange(changes, "修复建议", vuln.getRemediation(), blankToNull(req.getRemediation()));
        trackChange(changes, "复现/证据", vuln.getEvidence(), blankToNull(req.getEvidence()));
        trackChange(changes, "参考链接", vuln.getReferencesText(), blankToNull(req.getReferencesText()));
        trackChange(changes, "CWE", vuln.getCweId(), blankToNull(req.getCweId()));
        trackChange(changes, "CVSS评分", str(vuln.getCvssScore()), str(req.getCvssScore()));
        trackChange(changes, "CVSS向量", vuln.getCvssVector(), blankToNull(req.getCvssVector()));
        trackChange(changes, "受影响组件", vuln.getAffectedComponent(), blankToNull(req.getAffectedComponent()));
        trackChange(changes, "协议", vuln.getProtocol(), blankToNull(req.getProtocol()));
        trackChange(changes, "请求方法", vuln.getRequestMethod(), blankToNull(req.getRequestMethod()));
        trackChange(changes, "端口", str(vuln.getPort()), str(req.getPort()));
        trackChange(changes, "GHSA", vuln.getGhsaId(), blankToNull(req.getGhsaId()));
        trackChange(changes, "OSV", vuln.getOsvId(), blankToNull(req.getOsvId()));
        trackChange(changes, "披露时间", str(vuln.getPublishedAt()), str(req.getPublishedAt()));
        trackChange(changes, "情报状态", vuln.getVulnIntelStatus(), normalizeIntelStatus(req.getVulnIntelStatus()));
        trackChange(changes, "组件名称", vuln.getComponentName(), blankToNull(req.getComponentName()));
        trackChange(changes, "受影响版本范围", vuln.getAffectedVersionRange(), blankToNull(req.getAffectedVersionRange()));
        trackChange(changes, "修复版本", vuln.getFixedVersion(), blankToNull(req.getFixedVersion()));
        trackChange(changes, "CPE", vuln.getCpe(), blankToNull(req.getCpe()));
        trackChange(changes, "依赖层级", vuln.getDependencyScope(), normalizeDependencyScope(req.getDependencyScope()));
        trackChange(changes, "攻击向量", vuln.getAttackVector(), resolveAttackVector(req.getAttackVector(), req.getCvssVector()));

        vulnDuplicateGuard.requireNoDuplicate(
                req.getAppSubsystemId(),
                req.getAppSystemId(),
                req.getProjectAssetId(),
                VulnDuplicateGuard.FieldSnapshot.of(
                        blankToNull(vuln.getExternalId()),
                        blankToNull(req.getVendorVulnId()),
                        blankToNull(req.getCveId()),
                        req.getTitle() == null ? null : req.getTitle().trim(),
                        vuln.getFingerprint(),
                        vuln.getSourceRepoUrl(),
                        vuln.getSourceRepoBranch(),
                        vuln.getAppSubsystemVersion(),
                        vuln.getToolInstanceId()),
                vuln.getId());

        vuln.setTitle(req.getTitle().trim());
        vuln.setSeverityLevel(req.getSeverityLevel().trim().toUpperCase());
        vuln.setVendorVulnId(blankToNull(req.getVendorVulnId()));
        vuln.setCveId(blankToNull(req.getCveId()));
        vuln.setVulnType(blankToNull(req.getVulnType()));
        vuln.setLocation(blankToNull(req.getLocation()));
        vuln.setProjectAssetId(req.getProjectAssetId());
        vuln.setAppSystemId(req.getAppSystemId());
        vuln.setAppSubsystemId(req.getAppSubsystemId());
        vuln.setDescription(blankToNull(req.getDescription()));
        vuln.setImpact(blankToNull(req.getImpact()));
        vuln.setRemediation(blankToNull(req.getRemediation()));
        vuln.setEvidence(blankToNull(req.getEvidence()));
        vuln.setReferencesText(blankToNull(req.getReferencesText()));
        vuln.setCweId(blankToNull(req.getCweId()));
        vuln.setCvssScore(req.getCvssScore());
        vuln.setCvssVector(blankToNull(req.getCvssVector()));
        vuln.setProtocol(blankToNull(req.getProtocol()));
        vuln.setRequestMethod(blankToNull(req.getRequestMethod()));
        vuln.setPort(req.getPort());
        applyScaFieldsFromRequest(vuln, req.getGhsaId(), req.getOsvId(), req.getPublishedAt(),
                req.getVulnIntelStatus(), req.getComponentName(), req.getAffectedVersionRange(),
                req.getFixedVersion(), req.getCpe(), req.getDependencyScope(), req.getAttackVector(),
                req.getAffectedComponent(), req.getCvssVector());
        if (req.getCustomFields() != null) {
            trackChange(changes, "扩展字段", str(vuln.getCustomFields()), str(req.getCustomFields()));
            applyCatalogCustomFields(vuln, req.getCustomFields(), true);
        }
        vulnOrgAttributionService.applyOrgSnapshot(vuln, vuln.getOrgUnitId());
        vuln.setUpdatedAt(OffsetDateTime.now());
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        if (req.getTagIds() != null) {
            trackChange(changes, "标签", "", req.getTagIds().toString());
            vulnTagService.replace(saved.getId(), req.getTagIds(), user);
        }

        String summary = changes.isEmpty() ? "无字段变更" : String.join("；", changes);
        appendHistory(
                saved,
                saved.getDispositionStatus(),
                saved.getDispositionStatus(),
                "UPDATE_BASIC",
                "修改基本信息",
                summary,
                user,
                null);
        matchRegulatory(saved);
        vulnCountCache.invalidate();
        Vulnerability result = attachScaMeta(saved);
        vulnTagService.attach(java.util.List.of(result));
        return new VulnUpdateResult(result, summary);
    }

    public record VulnUpdateResult(Vulnerability vulnerability, String changeSummary) {
    }

    /**
     * Human-confirmed AI write-back: description / impact / remediation only.
     * Does not change disposition, false-positive, or risk-accepted flags.
     */
    @Transactional
    public Vulnerability applyAiTextFields(
            Long id, String description, String impact, String remediation, SysUser user) {
        menuPermissionService.requireAny(user, "vuln.detail.edit", "vuln.list.edit", "vuln.list.create");
        Vulnerability vuln = requireVisible(id, user);
        List<String> changes = new ArrayList<>();
        if (description != null) {
            trackChange(changes, "漏洞描述", vuln.getDescription(), blankToNull(description));
            vuln.setDescription(blankToNull(description));
        }
        if (impact != null) {
            trackChange(changes, "影响分析", vuln.getImpact(), blankToNull(impact));
            vuln.setImpact(blankToNull(impact));
        }
        if (remediation != null) {
            trackChange(changes, "修复建议", vuln.getRemediation(), blankToNull(remediation));
            vuln.setRemediation(blankToNull(remediation));
        }
        if (changes.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "没有可写入的字段变更");
        }
        vuln.setUpdatedAt(OffsetDateTime.now());
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        appendHistory(
                saved,
                saved.getDispositionStatus(),
                saved.getDispositionStatus(),
                "AI_ACCEPT",
                "采纳AI解读",
                String.join("；", changes),
                user,
                null);
        vulnCountCache.invalidate();
        return attachScaMeta(saved);
    }

    private static void trackChange(List<String> changes, String label, Object before, Object after) {
        String b = normalizeCompare(before);
        String a = normalizeCompare(after);
        if (Objects.equals(b, a)) {
            return;
        }
        changes.add(label + "：" + preview(b) + " → " + preview(a));
    }

    private static String normalizeCompare(Object v) {
        if (v == null) {
            return "";
        }
        String s = String.valueOf(v).trim();
        return s;
    }

    private static String preview(String v) {
        if (v == null || v.isEmpty()) {
            return "空";
        }
        String oneLine = v.replace('\n', ' ').replace('\r', ' ').trim();
        return oneLine.length() > 40 ? oneLine.substring(0, 40) + "…" : oneLine;
    }

    private static String str(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    @Transactional
    public Vulnerability updateDisposition(Long id, VulnDispositionRequest req, SysUser user) {
        Vulnerability vuln = requireVisible(id, user);
        assertDispositionAllowed(vuln, req, user);
        applyDisposition(vuln, req, user);
        Vulnerability saved = vulnerabilityRepository.save(vuln);
        vulnCountCache.invalidate();
        return saved;
    }

    /** Soft-delete vulnerability. Blocked when an active work order still references it. */
    @Transactional
    public Vulnerability softDelete(Long id, SysUser user, String remark) {
        menuPermissionService.requireAny(user, "vuln.list.delete", "vuln.detail.delete");
        Vulnerability vuln = requireVisible(id, user);
        WorkOrderService wos = workOrderServiceProvider.getIfAvailable();
        if (wos != null) {
            wos.findActiveTicketNo(vuln.getId()).ifPresent(ticket -> {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "漏洞仍有活跃工单 " + ticket + "，请先在工单中关闭或取消后再删除");
            });
        }
        OffsetDateTime now = OffsetDateTime.now();
        String from = vuln.getDispositionStatus();
        vuln.setDeletedAt(now);
        vuln.setUpdatedAt(now);
        vulnerabilityRepository.save(vuln);
        appendHistory(vuln, from, from, "DELETE", "删除漏洞",
                blankToNull(remark) != null ? blankToNull(remark) : "逻辑删除", user, null, null);
        vulnCountCache.invalidate();
        return vuln;
    }

    private void assertDispositionAllowed(Vulnerability vuln, VulnDispositionRequest req, SysUser user) {
        boolean forceRequested = Boolean.TRUE.equals(req.getForceClose())
                || Boolean.TRUE.equals(req.getMarkFalsePositive())
                || Boolean.TRUE.equals(req.getMarkRiskAccepted())
                || "FALSE_POSITIVE".equalsIgnoreCase(req.getDispositionStatus())
                || "ACCEPTED".equalsIgnoreCase(req.getDispositionStatus());
        boolean canForce = menuPermissionService.hasAny(user.getId(),
                "vuln.list.forceDisposition", "vuln.detail.forceDisposition");
        boolean canDisposition = menuPermissionService.hasAny(user.getId(),
                "vuln.list.disposition", "vuln.detail.disposition", "vuln.list.batch");

        WorkOrderService wos = workOrderServiceProvider.getIfAvailable();
        String activeTicket = wos == null ? null : wos.findActiveTicketNo(vuln.getId()).orElse(null);
        if (activeTicket != null) {
            boolean explicitForce = Boolean.TRUE.equals(req.getForceClose());
            if (explicitForce && canForce) {
                return;
            }
            if (explicitForce) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "没有强制改状态权限，不能绕过工单");
            }
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "该漏洞已在工单 " + activeTicket + " 中流转，请在工单内按流程改状态");
        }
        if (forceRequested && !canForce && !canDisposition) {
            menuPermissionService.requireAny(user,
                    "vuln.list.disposition", "vuln.detail.disposition",
                    "vuln.list.forceDisposition", "vuln.detail.forceDisposition");
        }
        if (!forceRequested) {
            menuPermissionService.requireAny(user,
                    "vuln.list.disposition", "vuln.detail.disposition", "vuln.list.batch");
        } else if (!canDisposition && !canForce) {
            menuPermissionService.requireAny(user,
                    "vuln.list.forceDisposition", "vuln.detail.forceDisposition",
                    "vuln.list.disposition", "vuln.detail.disposition");
        }
    }

    /** Backward-compatible helper for batch / simple callers. */
    @Transactional
    public Vulnerability updateDisposition(Long id, String status, SysUser user) {
        VulnDispositionRequest req = new VulnDispositionRequest();
        req.setDispositionStatus(status);
        return updateDisposition(id, req, user);
    }

    /**
     * 发起工单时按流程初始阶段写漏洞状态。初始阶段是待确认时保持未处置，不提前写成处置中。
     * 返回 false 表示这条漏洞不能发起。
     */
    @Transactional
    public boolean launchOnto(Vulnerability vuln, SysUser user, String remark,
                              String stageCode, String disposition, Long workflowVersionId) {
        if (vuln == null) {
            return false;
        }
        if (!"PENDING".equalsIgnoreCase(vuln.getDispositionStatus())) {
            return false;
        }
        if (vuln.isFalsePositiveMark() || vuln.isRiskAcceptedMark()) {
            return false;
        }
        String from = vuln.getDispositionStatus();
        String to = disposition == null || disposition.isBlank() ? "PENDING" : disposition;
        if (!to.equalsIgnoreCase(from)) {
            vuln.setDispositionStatus(to);
            vuln.setUpdatedAt(OffsetDateTime.now());
            vulnerabilityRepository.save(vuln);
        }
        WorkflowVersion published = workflowVersionId == null ? null
                : workflowVersionRepository.findById(workflowVersionId).orElse(null);
        appendHistory(vuln, from, to, "LAUNCH_BATCH", "发起处置工单",
                blankToNull(remark), user, published, stageCode == null ? "PENDING" : stageCode);
        vulnCountCache.invalidate();
        return true;
    }

    /** Sync vuln disposition + history from work-order stage change. */
    @Transactional
    public void applyFromWorkOrder(
            Vulnerability vuln,
            String fromStatus,
            String toStatus,
            String actionCode,
            String actionTitle,
            String remark,
            SysUser user,
            String stageCode,
            Long workflowVersionId,
            boolean markFalsePositive,
            boolean terminal) {
        applyFromWorkOrder(vuln, fromStatus, toStatus, actionCode, actionTitle, remark, user,
                stageCode, workflowVersionId, markFalsePositive, false, terminal);
    }

    public void applyFromWorkOrder(
            Vulnerability vuln,
            String fromStatus,
            String toStatus,
            String actionCode,
            String actionTitle,
            String remark,
            SysUser user,
            String stageCode,
            Long workflowVersionId,
            boolean markFalsePositive,
            boolean markRiskAccepted,
            boolean terminal) {
        if (markFalsePositive || markRiskAccepted) {
            toStatus = "CLOSED";
            terminal = true;
        }
        vuln.setDispositionStatus(toStatus);
        vuln.setUpdatedAt(OffsetDateTime.now());
        if (terminal || "CLOSED".equals(toStatus)) {
            vuln.setClosedAt(OffsetDateTime.now());
            if (markFalsePositive) {
                vuln.setFalsePositiveMark(true);
            }
            if (markRiskAccepted) {
                vuln.setRiskAcceptedMark(true);
            }
        } else {
            vuln.setClosedAt(null);
            if (!"CLOSED".equals(toStatus)) {
                vuln.setFalsePositiveMark(false);
                vuln.setRiskAcceptedMark(false);
            }
        }
        vulnerabilityRepository.save(vuln);
        WorkflowVersion version = workflowVersionId == null ? null
                : workflowVersionRepository.findById(workflowVersionId).orElse(null);
        appendHistory(vuln, fromStatus, toStatus, actionCode, actionTitle,
                blankToNull(remark), user, version, stageCode);
        vulnCountCache.invalidate();
    }

    /** Record work-order side event (reassign / approval reject) without changing disposition. */
    @Transactional
    public void recordWorkOrderEvent(
            Vulnerability vuln,
            String fromStatus,
            String toStatus,
            String actionCode,
            String actionTitle,
            String remark,
            SysUser user,
            String stageCode,
            Long workflowVersionId) {
        WorkflowVersion version = workflowVersionId == null ? null
                : workflowVersionRepository.findById(workflowVersionId).orElse(null);
        appendHistory(vuln, fromStatus, toStatus, actionCode, actionTitle,
                blankToNull(remark), user, version, stageCode);
    }

    @Transactional
    public Map<String, Object> batchDisposition(VulnBatchDispositionRequest req, SysUser user) {
        menuPermissionService.requireAny(user, "vuln.list.batch", "vuln.list.disposition");
        VulnDispositionRequest one = new VulnDispositionRequest();
        one.setDispositionStatus(req.getDispositionStatus());
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        int updated = 0;
        int skipped = 0;
        for (Long id : req.getIds()) {
            Vulnerability vuln = vulnerabilityRepository.findById(id).orElse(null);
            if (vuln == null || vuln.getDeletedAt() != null || !dataScopeService.isVisible(vuln, scope)) {
                skipped++;
                continue;
            }
            try {
                assertDispositionAllowed(vuln, one, user);
                applyDisposition(vuln, one, user);
                vulnerabilityRepository.save(vuln);
                updated++;
            } catch (ResponseStatusException ex) {
                skipped++;
            }
        }
        if (updated > 0) {
            vulnCountCache.invalidate();
        }
        Map<String, Object> result = new HashMap<>();
        result.put("updated", updated);
        result.put("skipped", skipped);
        result.put("dispositionStatus", normalizeStoredStatus(req.getDispositionStatus()));
        return result;
    }

    public List<Map<String, Object>> listDispositionHistory(Long vulnId, SysUser user) {
        requireVisible(vulnId, user);
        List<VulnDispositionHistory> rows =
                dispositionHistoryRepository.findByVulnIdOrderByCreatedAtDesc(vulnId);
        Set<Long> ids = rows.stream()
                .map(VulnDispositionHistory::getOperatorId)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        Map<Long, SysUser> users = ids.isEmpty()
                ? Map.of()
                : sysUserRepository.findAllById(ids).stream()
                .collect(Collectors.toMap(SysUser::getId, u -> u, (a, b) -> a));
        List<Map<String, Object>> out = new ArrayList<>();
        for (VulnDispositionHistory h : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", h.getId());
            m.put("vulnId", h.getVulnId());
            m.put("fromStatus", h.getFromStatus());
            m.put("toStatus", h.getToStatus());
            m.put("actionCode", h.getActionCode());
            m.put("actionTitle", h.getActionTitle());
            m.put("remark", h.getRemark());
            m.put("falsePositiveMark", h.isFalsePositiveMark());
            m.put("riskAcceptedMark", h.isRiskAcceptedMark());
            m.put("workflowId", h.getWorkflowId());
            m.put("workflowVersionId", h.getWorkflowVersionId());
            m.put("workflowStageCode", h.getWorkflowStageCode());
            m.put("operatorId", h.getOperatorId());
            SysUser op = h.getOperatorId() == null ? null : users.get(h.getOperatorId());
            m.put("operatorUsername", op != null
                    ? com.vuln.platform.util.UserLabels.format(op)
                    : h.getOperatorUsername());
            m.put("createdAt", h.getCreatedAt());
            out.add(m);
        }
        return out;
    }

    public Map<String, Object> workflowProgress(Long vulnId, SysUser user) {
        Vulnerability vuln = requireVisible(vulnId, user);
        Workflow wf = workflowRepository.findByIsDefaultTrue()
                .orElseGet(() -> workflowRepository.findByCode("STD_DISPOSITION").orElse(null));
        Map<String, Object> out = new HashMap<>();
        out.put("dispositionStatus", vuln.getDispositionStatus());
        out.put("falsePositiveMark", vuln.isFalsePositiveMark());
        out.put("riskAcceptedMark", vuln.isRiskAcceptedMark());
        out.put("currentStageCode", mapToWorkflowStage(vuln));
        if (wf == null) {
            out.put("workflowId", null);
            out.put("workflowName", null);
            out.put("versionNo", null);
            out.put("stages", List.of());
            return out;
        }
        WorkflowVersion published = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(wf.getId(), "PUBLISHED")
                .orElse(null);
        out.put("workflowId", wf.getId());
        out.put("workflowName", wf.getName());
        out.put("versionNo", published == null ? null : published.getVersionNo());
        out.put("workflowVersionId", published == null ? null : published.getId());
        out.put("stages", buildStageProgress(published, mapToWorkflowStage(vuln), vuln.isFalsePositiveMark()));
        return out;
    }

    private void applyDisposition(Vulnerability vuln, VulnDispositionRequest req, SysUser user) {
        String raw = normalizeStatus(req.getDispositionStatus());
        String from = vuln.getDispositionStatus();
        boolean markFp = Boolean.TRUE.equals(req.getMarkFalsePositive()) || "FALSE_POSITIVE".equals(raw);
        boolean markRa = Boolean.TRUE.equals(req.getMarkRiskAccepted()) || "ACCEPTED".equals(raw);
        boolean forceClose = Boolean.TRUE.equals(req.getForceClose());

        String to = normalizeStoredStatus(raw);
        if (markFp || markRa) {
            to = "CLOSED";
        }

        vuln.setDispositionStatus(to);
        vuln.setUpdatedAt(OffsetDateTime.now());

        if ("CLOSED".equals(to)) {
            vuln.setClosedAt(OffsetDateTime.now());
            if (markFp) {
                vuln.setFalsePositiveMark(true);
            }
            if (markRa) {
                vuln.setRiskAcceptedMark(true);
                VulnBaselineService baseline = baselineServiceProvider.getIfAvailable();
                if (baseline != null) {
                    baseline.removeFromAllBaselines(vuln.getId(), user);
                }
            }
        } else {
            vuln.setClosedAt(null);
            // Reopen clears marks
            vuln.setFalsePositiveMark(false);
            vuln.setRiskAcceptedMark(false);
        }

        String actionCode;
        String actionTitle;
        if (markFp) {
            actionCode = "MARK_FALSE_POSITIVE";
            actionTitle = "标记误报并关闭";
        } else if (markRa) {
            actionCode = "MARK_RISK_ACCEPTED";
            actionTitle = "风险接受并关闭";
        } else if (forceClose && "CLOSED".equals(to)) {
            actionCode = "FORCE_CLOSE";
            actionTitle = "强制关闭";
        } else {
            actionCode = "TRANSITION";
            actionTitle = dispositionTitle(to);
        }

        Workflow wf = workflowRepository.findByIsDefaultTrue().orElse(null);
        WorkflowVersion published = wf == null ? null : workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(wf.getId(), "PUBLISHED")
                .orElse(null);
        String stage = mapToWorkflowStage(vuln);
        appendHistory(
                vuln,
                from,
                to,
                actionCode,
                actionTitle,
                blankToNull(req.getRemark()),
                user,
                published,
                stage);

        if ("IN_PROGRESS".equals(to) && !"IN_PROGRESS".equals(from)) {
            ensureManualWorkOrder(vuln, user, published);
        }
    }

    private void ensureManualWorkOrder(Vulnerability vuln, SysUser user, WorkflowVersion published) {
        WorkOrderService wos = workOrderServiceProvider.getIfAvailable();
        if (wos == null) {
            return;
        }
        try {
            Long wfId = published != null ? published.getWorkflowId() : null;
            Long verId = published != null ? published.getId() : null;
            wos.createForLaunch(vuln, null, wfId, verId, "MANUAL", user, null);
        } catch (ResponseStatusException ex) {
            if (ex.getStatusCode() != HttpStatus.CONFLICT) {
                throw ex;
            }
        }
    }

    private void matchRegulatory(Vulnerability vuln) {
        RegulatoryVulnService svc = regulatoryVulnServiceProvider.getIfAvailable();
        if (svc != null) {
            svc.matchForVulnerability(vuln);
        }
    }

    private void appendHistory(
            Vulnerability vuln,
            String from,
            String to,
            String actionCode,
            String actionTitle,
            String remark,
            SysUser user,
            WorkflowVersion version) {
        appendHistory(vuln, from, to, actionCode, actionTitle, remark, user, version, mapToWorkflowStage(vuln));
    }

    private void appendHistory(
            Vulnerability vuln,
            String from,
            String to,
            String actionCode,
            String actionTitle,
            String remark,
            SysUser user,
            WorkflowVersion version,
            String stageCode) {
        VulnDispositionHistory h = new VulnDispositionHistory();
        h.setVulnId(vuln.getId());
        h.setFromStatus(from);
        h.setToStatus(to);
        h.setActionCode(actionCode);
        h.setActionTitle(actionTitle);
        h.setRemark(remark);
        h.setFalsePositiveMark(vuln.isFalsePositiveMark());
        h.setRiskAcceptedMark(vuln.isRiskAcceptedMark());
        if (version != null) {
            h.setWorkflowId(version.getWorkflowId());
            h.setWorkflowVersionId(version.getId());
        }
        h.setWorkflowStageCode(stageCode);
        if (user != null) {
            h.setOperatorId(user.getId());
            h.setOperatorUsername(com.vuln.platform.util.UserLabels.format(user));
        }
        h.setCreatedAt(OffsetDateTime.now());
        dispositionHistoryRepository.save(h);
    }

    private List<Map<String, Object>> buildStageProgress(
            WorkflowVersion published, String currentStage, boolean falsePositiveMark) {
        List<Map<String, Object>> stages = new ArrayList<>();
        if (published == null || published.getSnapshotJson() == null) {
            return defaultStages(currentStage, falsePositiveMark);
        }
        try {
            JsonNode root = objectMapper.readTree(published.getSnapshotJson());
            List<JsonNode> nodes = new ArrayList<>();
            root.path("stages").forEach(nodes::add);
            nodes.sort(Comparator.comparingInt(n -> n.path("sortOrder").asInt(0)));
            boolean seenCurrent = false;
            for (JsonNode n : nodes) {
                String code = n.path("code").asText("");
                String type = n.path("type").asText("");
                if ("ABNORMAL_TERMINAL".equals(type) && !"FALSE_POSITIVE".equals(code)) {
                    continue;
                }
                // Main path: skip FALSE_POSITIVE stage in steps; show as mark separately
                if ("FALSE_POSITIVE".equals(code)) {
                    continue;
                }
                boolean current = code.equals(currentStage);
                if (current) {
                    seenCurrent = true;
                }
                Map<String, Object> row = new HashMap<>();
                row.put("code", code);
                row.put("name", n.path("name").asText(code));
                row.put("type", type);
                row.put("current", current);
                row.put("reached", current || !seenCurrent && isStageBefore(code, currentStage));
                stages.add(row);
            }
            // Fix reached: all stages up to and including current
            int currentIdx = -1;
            for (int i = 0; i < stages.size(); i++) {
                if (Boolean.TRUE.equals(stages.get(i).get("current"))) {
                    currentIdx = i;
                    break;
                }
            }
            for (int i = 0; i < stages.size(); i++) {
                stages.get(i).put("reached", currentIdx >= 0 && i <= currentIdx);
                stages.get(i).put("current", i == currentIdx);
            }
            if (falsePositiveMark) {
                Map<String, Object> mark = new HashMap<>();
                mark.put("code", "FALSE_POSITIVE");
                mark.put("name", "误报标记");
                mark.put("type", "MARK");
                mark.put("current", true);
                mark.put("reached", true);
                mark.put("isMark", true);
                stages.add(mark);
            }
            return stages;
        } catch (Exception e) {
            return defaultStages(currentStage, falsePositiveMark);
        }
    }

    private static List<Map<String, Object>> defaultStages(String currentStage, boolean falsePositiveMark) {
        List<String[]> defs = List.of(
                new String[]{"PENDING", "待确认", "INITIAL"},
                new String[]{"FIXING", "修复中", "IN_PROGRESS"},
                new String[]{"VERIFIED", "已验证", "IN_PROGRESS"},
                new String[]{"CLOSED", "已关闭", "TERMINAL"});
        List<Map<String, Object>> stages = new ArrayList<>();
        int currentIdx = -1;
        for (int i = 0; i < defs.size(); i++) {
            if (defs.get(i)[0].equals(currentStage)) {
                currentIdx = i;
            }
        }
        if (currentIdx < 0) {
            currentIdx = 0;
        }
        for (int i = 0; i < defs.size(); i++) {
            Map<String, Object> row = new HashMap<>();
            row.put("code", defs.get(i)[0]);
            row.put("name", defs.get(i)[1]);
            row.put("type", defs.get(i)[2]);
            row.put("current", i == currentIdx);
            row.put("reached", i <= currentIdx);
            stages.add(row);
        }
        if (falsePositiveMark) {
            Map<String, Object> mark = new HashMap<>();
            mark.put("code", "FALSE_POSITIVE");
            mark.put("name", "误报标记");
            mark.put("type", "MARK");
            mark.put("current", true);
            mark.put("reached", true);
            mark.put("isMark", true);
            stages.add(mark);
        }
        return stages;
    }

    private static boolean isStageBefore(String code, String current) {
        List<String> order = List.of("PENDING", "FIXING", "VERIFIED", "CLOSED");
        int a = order.indexOf(code);
        int b = order.indexOf(current);
        return a >= 0 && b >= 0 && a < b;
    }

    private static String mapToWorkflowStage(Vulnerability vuln) {
        if (vuln.isFalsePositiveMark() && "CLOSED".equals(vuln.getDispositionStatus())) {
            return "CLOSED";
        }
        return switch (vuln.getDispositionStatus() == null ? "" : vuln.getDispositionStatus()) {
            case "PENDING" -> "PENDING";
            case "IN_PROGRESS" -> "FIXING";
            case "FIXED" -> "VERIFIED";
            case "CLOSED", "FALSE_POSITIVE", "ACCEPTED" -> "CLOSED";
            default -> "PENDING";
        };
    }

    private static String normalizeStoredStatus(String status) {
        String s = normalizeStatusStatic(status);
        if ("FALSE_POSITIVE".equals(s) || "ACCEPTED".equals(s)) {
            return "CLOSED";
        }
        return s;
    }

    private String normalizeStatus(String status) {
        return normalizeStatusStatic(status);
    }

    private static String normalizeStatusStatic(String status) {
        String s = status == null ? "" : status.trim().toUpperCase();
        if (!ALLOWED_STATUS.contains(s)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported dispositionStatus: " + status);
        }
        return s;
    }

    private static String dispositionTitle(String status) {
        return switch (status == null ? "" : status) {
            case "IN_PROGRESS" -> "发起整改";
            case "FIXED" -> "标记已修复";
            case "CLOSED" -> "关闭漏洞";
            case "PENDING" -> "回退未处置";
            default -> "漏洞处置";
        };
    }

    public Vulnerability requireVisible(Long id, SysUser user) {
        Vulnerability vuln = vulnerabilityRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, VULN_NOT_FOUND));
        if (vuln.getDeletedAt() != null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, VULN_NOT_FOUND);
        }
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        if (dataScopeService.isVisible(vuln, scope)) {
            return vuln;
        }
        WorkOrderService woService = workOrderServiceProvider.getIfAvailable();
        if (woService != null && woService.userCanAccessVulnerabilityViaWorkOrder(id, user)) {
            return vuln;
        }
        throw new ResponseStatusException(HttpStatus.NOT_FOUND, VULN_NOT_FOUND);
    }

    /** Fill common empty fields for display (mock/legacy rows). Does not persist. */
    public Vulnerability enrichForDisplay(Vulnerability vuln) {
        if (vuln == null) {
            return null;
        }
        // Avoid dirty-flush writing display defaults back to DB
        if (entityManager.contains(vuln)) {
            entityManager.detach(vuln);
        }
        attachScaMeta(vuln);
        boolean sca = Boolean.TRUE.equals(vuln.getScaVuln());
        String type = vuln.getVulnType() == null ? "" : vuln.getVulnType();
        String title = vuln.getTitle() == null ? "该漏洞" : vuln.getTitle();
        String location = vuln.getLocation() == null || vuln.getLocation().isBlank() ? "相关位置" : vuln.getLocation();

        if (isBlank(vuln.getDescription())) {
            vuln.setDescription(defaultDescription(type, title, location));
        }
        if (isBlank(vuln.getImpact())) {
            vuln.setImpact(defaultImpact(vuln.getSeverityLevel(), type));
        }
        if (isBlank(vuln.getRemediation())) {
            vuln.setRemediation(defaultRemediation(type));
        }
        if (isBlank(vuln.getEvidence())) {
            vuln.setEvidence("发现位置：" + location
                    + (isBlank(vuln.getVendorVulnId()) ? "" : "\n第三方编号：" + vuln.getVendorVulnId())
                    + (isBlank(vuln.getFingerprint()) ? "" : "\n指纹：" + vuln.getFingerprint()));
        }
        if (isBlank(vuln.getReferencesText())) {
            StringBuilder refs = new StringBuilder();
            if (!isBlank(vuln.getCveId())) {
                refs.append("https://nvd.nist.gov/vuln/detail/").append(vuln.getCveId());
            }
            refs.append(refs.isEmpty() ? "" : "\n");
            refs.append("https://owasp.org/www-project-top-ten/");
            if (!isBlank(vuln.getCweId())) {
                refs.append("\nhttps://cwe.mitre.org/data/definitions/")
                        .append(vuln.getCweId().replace("CWE-", ""))
                        .append(".html");
            }
            vuln.setReferencesText(refs.toString().trim());
        }
        if (isBlank(vuln.getCweId())) {
            vuln.setCweId(defaultCwe(type));
        }
        if (vuln.getCvssScore() == null) {
            vuln.setCvssScore(defaultCvss(vuln.getSeverityLevel()));
        }
        if (isBlank(vuln.getCvssVector())) {
            vuln.setCvssVector(defaultCvssVector(vuln.getSeverityLevel()));
        }
        if (isBlank(vuln.getAttackVector())) {
            vuln.setAttackVector(parseAttackVector(vuln.getCvssVector()));
        }
        if (!sca && isBlank(vuln.getAffectedComponent())) {
            vuln.setAffectedComponent(location);
        }
        if (!sca) {
            if (isBlank(vuln.getProtocol())) {
                vuln.setProtocol("HTTPS");
            }
            if (isBlank(vuln.getRequestMethod())) {
                vuln.setRequestMethod("GET");
            }
            if (vuln.getPort() == null) {
                vuln.setPort(443);
            }
        }
        return vuln;
    }

    public Vulnerability attachScaMeta(Vulnerability vuln) {
        if (vuln == null) {
            return null;
        }
        String code = null;
        if (vuln.getSourceTypeId() != null) {
            code = sourceTypeRepository.findById(vuln.getSourceTypeId()).map(SourceType::getCode).orElse(null);
        }
        vuln.setSourceTypeCode(code);
        vuln.setScaVuln(detectScaVuln(vuln, code));
        if (isBlank(vuln.getAttackVector())) {
            vuln.setAttackVector(parseAttackVector(vuln.getCvssVector()));
        }
        return vuln;
    }

    private void applyScaFieldsFromRequest(
            Vulnerability vuln,
            String ghsaId,
            String osvId,
            OffsetDateTime publishedAt,
            String vulnIntelStatus,
            String componentName,
            String affectedVersionRange,
            String fixedVersion,
            String cpe,
            String dependencyScope,
            String attackVector,
            String affectedComponent,
            String cvssVector) {
        vuln.setGhsaId(blankToNull(ghsaId));
        vuln.setOsvId(blankToNull(osvId));
        vuln.setPublishedAt(publishedAt);
        vuln.setVulnIntelStatus(normalizeIntelStatus(vulnIntelStatus));
        vuln.setAffectedVersionRange(blankToNull(affectedVersionRange));
        vuln.setFixedVersion(blankToNull(fixedVersion));
        vuln.setCpe(blankToNull(cpe));
        vuln.setDependencyScope(normalizeDependencyScope(dependencyScope));
        vuln.setAttackVector(resolveAttackVector(attackVector, cvssVector));

        String name = blankToNull(componentName);
        String affected = blankToNull(affectedComponent);
        if (name != null) {
            vuln.setComponentName(name);
            vuln.setAffectedComponent(affected != null ? affected : name);
        } else if (affected != null) {
            vuln.setAffectedComponent(affected);
            String sourceCode = resolveSourceTypeCode(vuln);
            if (detectScaVuln(vuln, sourceCode) || hasAnyScaHint(vuln)) {
                vuln.setComponentName(affected);
            }
        } else {
            vuln.setComponentName(null);
            vuln.setAffectedComponent(null);
        }
    }

    private String resolveSourceTypeCode(Vulnerability vuln) {
        if (vuln.getSourceTypeCode() != null) {
            return vuln.getSourceTypeCode();
        }
        if (vuln.getSourceTypeId() == null) {
            return null;
        }
        return sourceTypeRepository.findById(vuln.getSourceTypeId()).map(SourceType::getCode).orElse(null);
    }

    private static boolean detectScaVuln(Vulnerability vuln, String sourceTypeCode) {
        if ("SCA".equalsIgnoreCase(sourceTypeCode)) {
            return true;
        }
        return hasAnyScaHint(vuln);
    }

    private static boolean hasAnyScaHint(Vulnerability vuln) {
        if (!isBlank(vuln.getComponentName())
                || !isBlank(vuln.getAffectedVersionRange())
                || !isBlank(vuln.getFixedVersion())
                || !isBlank(vuln.getCpe())
                || !isBlank(vuln.getDependencyScope())
                || !isBlank(vuln.getGhsaId())
                || !isBlank(vuln.getOsvId())
                || vuln.getPublishedAt() != null
                || !isBlank(vuln.getVulnIntelStatus())) {
            return true;
        }
        Map<String, Object> cf = vuln.getCustomFields();
        if (cf == null || cf.isEmpty()) {
            return false;
        }
        return cf.containsKey("purl") || cf.containsKey("license") || cf.containsKey("dependencyPath");
    }

    private static String normalizeIntelStatus(String raw) {
        String v = blankToNull(raw);
        if (v == null) {
            return null;
        }
        String up = v.trim().toUpperCase(Locale.ROOT);
        return INTEL_STATUS.contains(up) ? up : null;
    }

    private static String normalizeDependencyScope(String raw) {
        String v = blankToNull(raw);
        if (v == null) {
            return null;
        }
        String up = v.trim().toUpperCase(Locale.ROOT);
        return DEPENDENCY_SCOPE.contains(up) ? up : null;
    }

    private static String resolveAttackVector(String attackVector, String cvssVector) {
        String av = blankToNull(attackVector);
        if (av != null) {
            return av.trim().toUpperCase(Locale.ROOT);
        }
        return parseAttackVector(cvssVector);
    }

    static String parseAttackVector(String cvssVector) {
        if (isBlank(cvssVector)) {
            return null;
        }
        Matcher m = CVSS_AV.matcher(cvssVector);
        return m.find() ? m.group(1).toUpperCase(Locale.ROOT) : null;
    }

    private static String defaultDescription(String type, String title, String location) {
        return switch (type) {
            case "注入" -> "在「" + location + "」检测到疑似注入类缺陷（" + title + "）。攻击者可能通过构造恶意输入干扰后端查询或命令执行。";
            case "跨站脚本" -> "在「" + location + "」检测到疑似跨站脚本（XSS）风险（" + title + "）。未充分过滤的输出可能导致脚本在用户浏览器中执行。";
            case "权限控制" -> "在「" + location + "」检测到疑似权限控制不足（" + title + "）。未授权用户可能访问或操作受限资源。";
            case "信息泄露" -> "在「" + location + "」检测到疑似敏感信息暴露（" + title + "）。响应或页面中可能包含不应对外公开的数据。";
            case "代码执行" -> "在「" + location + "」检测到疑似远程/本地代码执行风险（" + title + "）。恶意输入可能导致非预期代码被执行。";
            case "配置缺陷" -> "在「" + location + "」检测到疑似不安全配置（" + title + "）。默认口令、调试开关或宽松策略可能扩大攻击面。";
            default -> "漏洞「" + title + "」位于「" + location + "」。请结合类型、级别与复现信息评估风险并安排修复。";
        };
    }

    private static String defaultImpact(String severity, String type) {
        String sev = severity == null ? "UNKNOWN" : severity.toUpperCase();
        String base = switch (sev) {
            case "CRITICAL" -> "可能导致核心业务被接管、大规模数据泄露或服务不可用。";
            case "HIGH" -> "可能导致敏感数据泄露、越权操作或关键功能被滥用。";
            case "MEDIUM" -> "在一定条件下可被利用，造成局部数据暴露或业务逻辑绕过。";
            case "LOW" -> "利用条件较严或影响有限，仍建议按规范修复以降低累积风险。";
            default -> "需结合资产暴露面与业务场景进一步评估。";
        };
        if ("注入".equals(type) || "代码执行".equals(type)) {
            return base + " 此类缺陷一旦被利用，往往可直接触及数据层或执行环境。";
        }
        return base;
    }

    private static String defaultRemediation(String type) {
        return switch (type) {
            case "注入" -> "1. 使用参数化查询/预编译语句，禁止拼接不可信输入；\n2. 对输入做白名单校验与编码；\n3. 最小权限访问数据库，关闭危险功能。";
            case "跨站脚本" -> "1. 输出编码（HTML/JS/URL 上下文分别处理）；\n2. 启用 Content-Security-Policy；\n3. 对富文本做严格白名单过滤。";
            case "权限控制" -> "1. 服务端强制鉴权与对象级授权校验；\n2. 禁止仅依赖前端隐藏或客户端参数；\n3. 关键操作增加二次校验与审计。";
            case "信息泄露" -> "1. 脱敏响应中的敏感字段；\n2. 关闭调试信息与详细错误栈；\n3. 检查日志与备份中的明文密钥。";
            case "代码执行" -> "1. 禁止执行不可信命令/反序列化不可信数据；\n2. 沙箱隔离与命令白名单；\n3. 及时升级受影响组件。";
            case "配置缺陷" -> "1. 修改默认口令并强制复杂度；\n2. 关闭非必要服务与调试端口；\n3. 按基线加固并定期复核。";
            default -> "1. 确认漏洞可复现范围与影响资产；\n2. 按厂商/框架官方公告修复或升级；\n3. 修复后回归验证并保留证据。";
        };
    }

    private static String defaultCwe(String type) {
        return switch (type) {
            case "注入" -> "CWE-89";
            case "跨站脚本" -> "CWE-79";
            case "权限控制" -> "CWE-284";
            case "信息泄露" -> "CWE-200";
            case "代码执行" -> "CWE-94";
            case "配置缺陷" -> "CWE-16";
            default -> "CWE-1035";
        };
    }

    private static java.math.BigDecimal defaultCvss(String severity) {
        String sev = severity == null ? "" : severity.toUpperCase();
        return switch (sev) {
            case "CRITICAL" -> new java.math.BigDecimal("9.8");
            case "HIGH" -> new java.math.BigDecimal("7.5");
            case "MEDIUM" -> new java.math.BigDecimal("5.3");
            case "LOW" -> new java.math.BigDecimal("3.1");
            default -> new java.math.BigDecimal("5.0");
        };
    }

    private static String defaultCvssVector(String severity) {
        String sev = severity == null ? "" : severity.toUpperCase();
        return switch (sev) {
            case "CRITICAL" -> "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
            case "HIGH" -> "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
            case "MEDIUM" -> "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N";
            case "LOW" -> "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N";
            default -> "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N";
        };
    }

    private static boolean isBlank(String v) {
        return v == null || v.isBlank();
    }

    private static String blankToNull(String v) {
        return v == null || v.isBlank() ? null : v.trim();
    }

    private void applyCatalogCustomFields(Vulnerability vuln, Map<String, Object> incoming, boolean mergeUnknown) {
        if (incoming == null) {
            return;
        }
        Map<String, Object> merged = new LinkedHashMap<>();
        if (vuln.getCustomFields() != null) {
            merged.putAll(vuln.getCustomFields());
        }
        Set<String> catalogKeys = vulnFieldDefService.enabledDefs().stream()
                .map(com.vuln.platform.domain.VulnFieldDef::getFieldKey)
                .collect(Collectors.toSet());
        for (Map.Entry<String, Object> e : incoming.entrySet()) {
            String key = e.getKey();
            if (key == null || key.isBlank() || VulnFieldDefService.CORE_TARGETS.contains(key)) {
                continue;
            }
            if (!catalogKeys.contains(key) && !vulnFieldDefService.existsKey(key)) {
                continue;
            }
            Object val = e.getValue();
            if (val == null || (val instanceof String s && s.isBlank())) {
                merged.remove(key);
            } else {
                merged.put(key, val);
            }
        }
        vuln.setCustomFields(merged.isEmpty() ? null : merged);
    }
}
