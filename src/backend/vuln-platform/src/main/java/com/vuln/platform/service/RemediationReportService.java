package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.util.UserLabels;
import com.vuln.platform.web.dto.RemReportLaunchRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class RemediationReportService {

    public static final int MAX_SYNC = 500;
    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnQueryService vulnQueryService;
    private final RemediationReportRepository reportRepository;
    private final RemediationReportItemRepository itemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final AppSystemRepository appSystemRepository;
    private final DataScopeService dataScopeService;
    private final VulnManagementService vulnManagementService;
    private final WorkflowService workflowService;
    private final VulnCountCache vulnCountCache;
    private final WorkOrderService workOrderService;
    private final WorkOrderRepository workOrderRepository;
    private final SysUserRepository sysUserRepository;
    private final OrgUnitRepository orgUnitRepository;

    public Map<String, Object> preview(RemReportLaunchRequest req, SysUser user) {
        Prep prep = prepare(req, user, false);
        return toPreviewMap(prep, user);
    }

    @Transactional
    public Map<String, Object> launch(RemReportLaunchRequest req, SysUser user) {
        Prep prep = prepare(req, user, true);
        if (prep.eligible.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "没有可发起的漏洞（需未处置且属于同一系统模块）");
        }

        LaunchPlan plan = resolveLaunchPlan(prep, user);
        WorkOrderService.StageRef start = workOrderService.initialStage(plan.workflowVersionId);
        String startDisposition = WorkOrderService.dispositionFor(start.code(), start.type());

        String remark = blankToNull(req.getRemark());
        String title = blankToNull(req.getTitle());
        if (title == null) {
            title = suggestedTitle(prep);
        }

        int success = 0;
        int skipped = 0;
        List<Vulnerability> included = new ArrayList<>();
        List<Map<String, Object>> skipSamples = new ArrayList<>();
        for (Candidate c : prep.candidates) {
            if (c.skipReason != null) {
                skipped++;
                if (skipSamples.size() < 30) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("vulnId", c.vuln.getId());
                    row.put("title", c.vuln.getTitle());
                    row.put("reason", c.skipReason);
                    skipSamples.add(row);
                }
                continue;
            }
            String launchRemark = remark == null ? "批量发起处置工单" : ("批量发起处置工单：" + remark);
            boolean ok = vulnManagementService.launchOnto(
                    c.vuln, user, launchRemark, start.code(), startDisposition, plan.workflowVersionId);
            if (ok) {
                included.add(c.vuln);
                success++;
            } else {
                skipped++;
                if (skipSamples.size() < 30) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("vulnId", c.vuln.getId());
                    row.put("title", c.vuln.getTitle());
                    row.put("reason", "状态不允许发起");
                    skipSamples.add(row);
                }
            }
        }

        WorkOrder batchWo = null;
        if (!included.isEmpty()) {
            batchWo = workOrderService.createBatch(
                    included, title, plan.workflowId, plan.workflowVersionId, user, plan.handlerId);
        }

        vulnCountCache.invalidate();

        Map<String, Object> out = toPreviewMap(prep, user);
        out.put("successCount", success);
        out.put("skippedCount", skipped);
        out.put("skipSamples", skipSamples);
        if (batchWo != null) {
            out.put("workOrderId", batchWo.getId());
            out.put("ticketNo", batchWo.getTicketNo());
            out.put("assigneeId", batchWo.getAssigneeId());
            out.put("assigneeName", userLabel(batchWo.getAssigneeId()));
            out.put("title", batchWo.getTitle());
        }
        return out;
    }

    public Map<String, Object> detail(Long id, SysUser user) {
        RemediationReport report = reportRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "整改报告不存在"));
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<RemediationReportItem> items = itemRepository.findByReportIdOrderByIdAsc(report.getId());
        if (!scope.all()) {
            boolean anyVisible = items.stream()
                    .map(i -> vulnerabilityRepository.findById(i.getVulnId()).orElse(null))
                    .filter(Objects::nonNull)
                    .anyMatch(v -> dataScopeService.isVisible(v, scope));
            if (!anyVisible) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "整改报告不存在");
            }
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", report.getId());
        m.put("reportNo", report.getReportNo());
        m.put("title", report.getTitle());
        m.put("status", report.getStatus());
        m.put("launchMode", report.getLaunchMode());
        m.put("appSystemId", report.getAppSystemId());
        m.put("appSubsystemId", report.getAppSubsystemId());
        m.put("appSystemName", report.getAppSystemId() == null ? null
                : appSystemRepository.findById(report.getAppSystemId()).map(AppSystem::getName).orElse(null));
        m.put("appSubsystemName", appSubsystemRepository.findById(report.getAppSubsystemId())
                .map(AppSubsystem::getName).orElse(null));
        m.put("totalCount", report.getTotalCount());
        m.put("successCount", report.getSuccessCount());
        m.put("skippedCount", report.getSkippedCount());
        m.put("remark", report.getRemark());
        m.put("filterSnapshot", report.getFilterSnapshot());
        m.put("workflowId", report.getWorkflowId());
        m.put("workflowVersionId", report.getWorkflowVersionId());
        m.put("assigneeId", report.getAssigneeId());
        m.put("assigneeName", report.getAssigneeId() == null ? null
                : sysUserRepository.findById(report.getAssigneeId()).map(SysUser::getDisplayName).orElse(null));
        m.put("workOrderId", report.getWorkOrderId());
        m.put("ticketNo", report.getWorkOrderId() == null ? null
                : workOrderRepository.findById(report.getWorkOrderId()).map(WorkOrder::getTicketNo).orElse(null));
        m.put("createdBy", report.getCreatedBy());
        m.put("createdAt", report.getCreatedAt());
        m.put("updatedAt", report.getUpdatedAt());
        m.put("closedAt", report.getClosedAt());

        Long uniqueWoId = report.getWorkOrderId();
        List<Map<String, Object>> itemRows = new ArrayList<>();
        for (RemediationReportItem it : items) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", it.getId());
            row.put("vulnId", it.getVulnId());
            row.put("itemStatus", it.getItemStatus());
            row.put("skipReason", it.getSkipReason());
            row.put("workOrderId", it.getWorkOrderId() != null ? it.getWorkOrderId() : uniqueWoId);
            vulnerabilityRepository.findById(it.getVulnId()).ifPresent(v -> {
                row.put("title", v.getTitle());
                row.put("severityLevel", v.getSeverityLevel());
                row.put("dispositionStatus", v.getDispositionStatus());
                row.put("vendorVulnId", v.getVendorVulnId());
            });
            itemRows.add(row);
        }
        m.put("items", itemRows);
        return m;
    }

    public Page<Map<String, Object>> list(Long appSubsystemId, int page, int size, SysUser user) {
        PageRequest pr = PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100),
                Sort.by(Sort.Direction.DESC, "createdAt"));
        Page<RemediationReport> pg = appSubsystemId != null
                ? reportRepository.findByAppSubsystemIdOrderByCreatedAtDesc(appSubsystemId, pr)
                : reportRepository.findAllByOrderByCreatedAtDesc(pr);
        return pg.map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId());
            m.put("reportNo", r.getReportNo());
            m.put("title", r.getTitle());
            m.put("status", r.getStatus());
            m.put("launchMode", r.getLaunchMode());
            m.put("appSubsystemId", r.getAppSubsystemId());
            m.put("appSubsystemName", appSubsystemRepository.findById(r.getAppSubsystemId())
                    .map(AppSubsystem::getName).orElse(null));
            m.put("totalCount", r.getTotalCount());
            m.put("successCount", r.getSuccessCount());
            m.put("skippedCount", r.getSkippedCount());
            m.put("workOrderId", r.getWorkOrderId());
            m.put("ticketNo", r.getWorkOrderId() == null ? null
                    : workOrderRepository.findById(r.getWorkOrderId()).map(WorkOrder::getTicketNo).orElse(null));
            m.put("assigneeId", r.getAssigneeId());
            m.put("assigneeName", r.getAssigneeId() == null ? null
                    : sysUserRepository.findById(r.getAssigneeId()).map(SysUser::getDisplayName).orElse(null));
            m.put("createdAt", r.getCreatedAt());
            return m;
        });
    }

    private Prep prepare(RemReportLaunchRequest req, SysUser user, boolean forLaunch) {
        if (req == null || req.getMode() == null || req.getMode().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请指定发起方式 mode=SELECTION|FILTER");
        }
        String mode = req.getMode().trim().toUpperCase(Locale.ROOT);
        if (!Set.of("SELECTION", "FILTER").contains(mode)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "mode 仅支持 SELECTION 或 FILTER");
        }

        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<Vulnerability> loaded = new ArrayList<>();
        Map<String, Object> filterSnapshot = null;

        if ("SELECTION".equals(mode)) {
            List<Long> ids = req.getIds() == null ? List.of() : req.getIds().stream().filter(Objects::nonNull).distinct().toList();
            if (ids.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请先勾选漏洞");
            }
            if (ids.size() > MAX_SYNC) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单次最多 " + MAX_SYNC + " 条，请缩小范围");
            }
            for (Long id : ids) {
                Optional<Vulnerability> ov = vulnerabilityRepository.findById(id);
                if (ov.isPresent() && dataScopeService.isVisible(ov.get(), scope)) {
                    loaded.add(ov.get());
                }
            }
        } else {
            Map<String, Object> filter = req.getFilter() == null ? new LinkedHashMap<>() : new LinkedHashMap<>(req.getFilter());
            filterSnapshot = new LinkedHashMap<>(filter);
            Long subsystemId = asLong(filter.get("appSubsystemId"));
            if (subsystemId == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "按筛选发起时请先选择「系统模块」，以确保不跨系统模块");
            }
            String disp = asString(filter.get("dispositionStatus"));
            if (disp == null || disp.isBlank()) {
                filter.put("dispositionStatus", "PENDING");
                filterSnapshot = new LinkedHashMap<>(filter);
            }
            loaded.addAll(queryByFilter(filter, scope));
            if (loaded.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "当前筛选没有可处理的漏洞");
            }
        }

        // resolve subsystem uniqueness
        Set<Long> subIds = new LinkedHashSet<>();
        for (Vulnerability v : loaded) {
            if (v.getAppSubsystemId() != null) {
                subIds.add(v.getAppSubsystemId());
            }
        }
        if (subIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "所选漏洞均未关联系统模块，无法发起整改报告");
        }
        if (subIds.size() > 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "不能跨系统模块发起整改（当前涉及 " + subIds.size() + " 个系统模块），请筛选到同一系统模块");
        }
        Long subsystemId = subIds.iterator().next();
        AppSubsystem sub = appSubsystemRepository.findById(subsystemId).orElse(null);
        Long systemId = sub != null ? sub.getAppSystemId() : loaded.get(0).getAppSystemId();

        List<Candidate> candidates = new ArrayList<>();
        List<Vulnerability> eligible = new ArrayList<>();
        for (Vulnerability v : loaded) {
            if (v.getAppSubsystemId() == null) {
                candidates.add(new Candidate(v, "未关联系统模块"));
                continue;
            }
            if (!subsystemId.equals(v.getAppSubsystemId())) {
                candidates.add(new Candidate(v, "不属于目标系统模块"));
                continue;
            }
            String reason = eligibilityReason(v);
            if (reason != null) {
                candidates.add(new Candidate(v, reason));
            } else {
                candidates.add(new Candidate(v, null));
                eligible.add(v);
            }
        }

        if (eligible.size() > MAX_SYNC) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "可发起条数超过 " + MAX_SYNC + "，请缩小筛选范围");
        }

        Prep prep = new Prep();
        prep.mode = mode;
        prep.candidates = candidates;
        prep.eligible = eligible;
        prep.subsystemId = subsystemId;
        prep.systemId = systemId;
        prep.subsystem = sub;
        prep.filterSnapshot = filterSnapshot;
        return prep;
    }

    private String eligibilityReason(Vulnerability v) {
        if (!"PENDING".equalsIgnoreCase(v.getDispositionStatus())) {
            return "非未处置状态（" + v.getDispositionStatus() + "）";
        }
        if (v.isFalsePositiveMark() || v.isRiskAcceptedMark()) {
            return "已有误报/风险接受标记";
        }
        return null;
    }

    private List<Vulnerability> queryByFilter(Map<String, Object> filter, DataScopeService.EffectiveScope scope) {
        String severity = asString(filter.get("severity"));
        String dispositionStatus = asString(filter.get("dispositionStatus"));
        String keyword = asString(filter.get("keyword"));
        if (filter.containsKey("conditions")) {
            return vulnQueryService.search(
                    scope,
                    keyword,
                    vulnQueryService.parse(filter.get("conditions")),
                    PageRequest.of(0, MAX_SYNC, Sort.by(Sort.Direction.DESC, "updatedAt").and(Sort.by(Sort.Direction.DESC, "id")))
            ).getContent();
        }
        String toolInstanceId = asString(filter.get("toolInstanceId"));
        Long appSystemId = asLong(filter.get("appSystemId"));
        Long appSubsystemId = asLong(filter.get("appSubsystemId"));
        OffsetDateTime from = parseUpdatedFrom(asString(filter.get("updatedFrom")));
        OffsetDateTime to = parseUpdatedTo(asString(filter.get("updatedTo")));

        return vulnerabilityRepository.searchVisibleList(
                scope.all(),
                emptySafe(scope.projectIds()),
                emptySafe(scope.appSystemIds()),
                emptySafe(scope.appSubsystemIds()),
                emptySafe(scope.orgUnitIds()),
                scope.sourceTypeIds() == null || scope.sourceTypeIds().isEmpty(),
                emptySafe(scope.sourceTypeIds()),
                severity,
                dispositionStatus,
                keyword,
                from != null,
                from != null ? from : OffsetDateTime.parse("1970-01-01T00:00:00Z"),
                to != null,
                to != null ? to : OffsetDateTime.parse("1970-01-01T00:00:00Z"),
                appSystemId != null,
                appSystemId != null ? appSystemId : -1L,
                appSubsystemId != null,
                appSubsystemId != null ? appSubsystemId : -1L,
                toolInstanceId != null,
                toolInstanceId != null ? toolInstanceId : "",
                PageRequest.of(0, MAX_SYNC, Sort.by(Sort.Direction.DESC, "updatedAt").and(Sort.by(Sort.Direction.DESC, "id")))
        );
    }

    private Map<String, Object> toPreviewMap(Prep prep, SysUser user) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", prep.mode);
        m.put("appSystemId", prep.systemId);
        m.put("appSubsystemId", prep.subsystemId);
        AppSystem system = prep.systemId == null ? null : appSystemRepository.findById(prep.systemId).orElse(null);
        AppSubsystem sub = prep.subsystem;
        m.put("appSystemName", system == null ? null : system.getName());
        m.put("appSystemCode", system == null ? null : system.getCode());
        m.put("appSubsystemName", sub != null ? sub.getName() : null);
        m.put("appSubsystemCode", sub != null ? sub.getCode() : null);
        m.put("systemType", system == null ? null : system.getSystemType());
        m.put("certLevel", system == null ? null : system.getCertLevel());
        m.put("internetFacing", system == null ? null : system.getInternetFacing());
        Long bizDept = sub != null && sub.getBizDeptId() != null
                ? sub.getBizDeptId()
                : (system == null ? null : system.getBizDeptId());
        Long devDept = sub != null && sub.getDevDeptId() != null
                ? sub.getDevDeptId()
                : (system == null ? null : system.getDevDeptId());
        m.put("bizDeptName", orgName(bizDept));
        m.put("devDeptName", orgName(devDept));
        m.put("systemOwnerName", system == null ? null : userLabel(system.getOwnerUserId()));
        m.put("subsystemOwnerName", sub == null ? null : userLabel(sub.getOwnerUserId()));
        m.put("suggestedTitle", suggestedTitle(prep));
        m.put("totalCount", prep.candidates.size());
        m.put("eligibleCount", prep.eligible.size());
        m.put("skippedCount", prep.candidates.size() - prep.eligible.size());
        m.put("maxSync", MAX_SYNC);

        LaunchPlan plan = resolveLaunchPlan(prep, user);
        m.put("workflowName", plan.workflowName);
        m.put("bindingRuleName", plan.bindingRuleName);
        m.put("workflowMatchSource", plan.matchSource);
        m.put("nextStageCode", plan.nextStageCode);
        m.put("nextStageName", plan.nextStageName);
        m.put("nextHandlerId", plan.handlerId);
        m.put("nextHandlerName", userLabel(plan.handlerId));
        m.put("nextHandlerSource", plan.handlerSource);

        List<Map<String, Object>> eligibleItems = new ArrayList<>();
        for (Vulnerability v : prep.eligible) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vulnId", v.getId());
            row.put("title", v.getTitle());
            row.put("severityLevel", v.getSeverityLevel());
            row.put("vendorVulnId", v.getVendorVulnId());
            row.put("location", v.getLocation());
            row.put("dispositionStatus", v.getDispositionStatus());
            eligibleItems.add(row);
        }
        m.put("eligibleItems", eligibleItems);

        List<Map<String, Object>> skips = new ArrayList<>();
        for (Candidate c : prep.candidates) {
            if (c.skipReason == null) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vulnId", c.vuln.getId());
            row.put("title", c.vuln.getTitle());
            row.put("reason", c.skipReason);
            skips.add(row);
            if (skips.size() >= 50) break;
        }
        m.put("skipSamples", skips);
        return m;
    }

    private String suggestedTitle(Prep prep) {
        String subName = prep.subsystem != null ? prep.subsystem.getName() : String.valueOf(prep.subsystemId);
        return "处置工单 · " + subName + " · " + prep.eligible.size() + " 条";
    }

    private LaunchPlan resolveLaunchPlan(Prep prep, SysUser user) {
        LaunchPlan plan = new LaunchPlan();
        Vulnerability first = prep.eligible.isEmpty() ? null : prep.eligible.get(0);
        WorkflowService.MatchedWorkflow matched = workflowService.resolveForVulnerability(first);
        WorkflowVersion ver = matched.published();
        if (matched.workflow() != null) {
            plan.workflowId = matched.workflow().getId();
            plan.workflowName = matched.workflow().getName();
        }
        if (ver != null) {
            plan.workflowVersionId = ver.getId();
        }
        if (matched.rule() != null) {
            plan.bindingRuleName = matched.rule().getName();
        }
        plan.matchSource = matched.source();
        NextStage next = resolveNextStage(ver);
        plan.nextStageCode = next.code;
        plan.nextStageName = next.name;

        Long handlerId = first == null ? null : workOrderService.resolveAssignee(first, user);
        if (handlerId == null && prep.subsystem != null) {
            handlerId = prep.subsystem.getOwnerUserId();
        }
        if (handlerId == null && prep.systemId != null) {
            handlerId = appSystemRepository.findById(prep.systemId).map(AppSystem::getOwnerUserId).orElse(null);
        }
        if (handlerId == null && user != null) {
            handlerId = user.getId();
        }
        plan.handlerId = handlerId;
        Long subOwner = prep.subsystem == null ? null : prep.subsystem.getOwnerUserId();
        Long sysOwner = prep.systemId == null ? null
                : appSystemRepository.findById(prep.systemId).map(AppSystem::getOwnerUserId).orElse(null);
        if (handlerId != null && handlerId.equals(subOwner)) {
            plan.handlerSource = "系统模块负责人";
        } else if (handlerId != null && handlerId.equals(sysOwner)) {
            plan.handlerSource = "应用系统负责人";
        } else if (user != null && handlerId != null && handlerId.equals(user.getId())) {
            plan.handlerSource = "发起人";
        } else {
            plan.handlerSource = "指定处理人";
        }
        return plan;
    }

    private NextStage resolveNextStage(WorkflowVersion ver) {
        WorkOrderService.StageRef start = workOrderService.initialStage(ver == null ? null : ver.getId());
        return new NextStage(start.code(), start.name());
    }

    private String orgName(Long id) {
        if (id == null) {
            return null;
        }
        return orgUnitRepository.findById(id).map(OrgUnit::getName).orElse(null);
    }

    private String userLabel(Long userId) {
        if (userId == null) {
            return null;
        }
        return sysUserRepository.findById(userId).map(UserLabels::format).orElse("#" + userId);
    }

    private String nextReportNo(OffsetDateTime now) {
        String day = now.atZoneSameInstant(ZONE).toLocalDate().format(DateTimeFormatter.BASIC_ISO_DATE);
        String suffix = String.format("%06d", (System.currentTimeMillis() % 1_000_000));
        return "RPT-" + day + "-" + suffix;
    }

    private static Collection<Long> emptySafe(Collection<Long> c) {
        return c == null || c.isEmpty() ? List.of(-1L) : c;
    }

    private static String blankToNull(String s) {
        if (s == null || s.isBlank()) return null;
        return s.trim();
    }

    private static String asString(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static Long asLong(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static OffsetDateTime parseUpdatedFrom(String v) {
        if (v == null || v.isBlank()) return null;
        try {
            if (v.length() <= 10) {
                return LocalDate.parse(v).atStartOfDay(ZONE).toOffsetDateTime();
            }
            return OffsetDateTime.parse(v);
        } catch (Exception e) {
            return null;
        }
    }

    private static OffsetDateTime parseUpdatedTo(String v) {
        if (v == null || v.isBlank()) return null;
        try {
            if (v.length() <= 10) {
                return LocalDate.parse(v).atTime(23, 59, 59).atZone(ZONE).toOffsetDateTime();
            }
            return OffsetDateTime.parse(v);
        } catch (Exception e) {
            return null;
        }
    }

    private static final class Candidate {
        final Vulnerability vuln;
        final String skipReason;

        Candidate(Vulnerability vuln, String skipReason) {
            this.vuln = vuln;
            this.skipReason = skipReason;
        }
    }

    private static final class Prep {
        String mode;
        List<Candidate> candidates;
        List<Vulnerability> eligible;
        Long subsystemId;
        Long systemId;
        AppSubsystem subsystem;
        Map<String, Object> filterSnapshot;
    }

    private static final class LaunchPlan {
        Long workflowId;
        Long workflowVersionId;
        String workflowName;
        String bindingRuleName;
        String matchSource;
        String nextStageCode;
        String nextStageName;
        Long handlerId;
        String handlerSource;
    }

    private record NextStage(String code, String name) {}
}
