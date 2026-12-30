package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.web.dto.WorkOrderApprovalDecisionRequest;
import com.vuln.platform.web.dto.WorkOrderItemOutcomesRequest;
import com.vuln.platform.web.dto.WorkOrderReassignRequest;
import com.vuln.platform.web.dto.WorkOrderTransitionRequest;
import com.vuln.platform.util.UserLabels;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class WorkOrderService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final WorkOrderRepository workOrderRepository;
    private final WorkOrderItemRepository workOrderItemRepository;
    private final WorkOrderApprovalRepository approvalRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final WorkflowRepository workflowRepository;
    private final WorkflowVersionRepository workflowVersionRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final AppSystemRepository appSystemRepository;
    private final SysUserRepository sysUserRepository;
    private final UserRoleRepository userRoleRepository;
    private final RoleRepository roleRepository;
    private final DataScopeService dataScopeService;
    private final VulnManagementService vulnManagementService;
    private final ObjectMapper objectMapper;
    private final WorkOrderHandlerLogRepository handlerLogRepository;
    private final WorkOrderAttachmentRepository attachmentRepository;
    private final WorkOrderChecklistService workOrderChecklistService;
    private final InAppNotificationService inAppNotificationService;
    private final com.vuln.platform.storage.StoredFiles storedFiles;

    private static final long MAX_ATTACH_BYTES = 20L * 1024 * 1024;
    private static final Set<String> ATTACH_EXT = Set.of(
            "pdf", "png", "jpg", "jpeg", "gif", "webp", "doc", "docx",
            "xls", "xlsx", "txt", "log", "zip", "7z", "rar");

    @Transactional
    public WorkOrder createForLaunch(Vulnerability vuln, Long reportId, Long workflowId, Long workflowVersionId,
                                     String launchType, SysUser actor, Long preferredAssigneeId) {
        if (vuln == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞不存在");
        }
        assertNoActiveItem(vuln.getId());

        OffsetDateTime now = OffsetDateTime.now();
        Long assigneeId = preferredAssigneeId != null ? preferredAssigneeId : resolveAssignee(vuln, actor);

        WorkOrder wo = new WorkOrder();
        wo.setTicketNo(nextTicketNo(now));
        wo.setTitle(vuln.getTitle() == null ? ("漏洞#" + vuln.getId()) : vuln.getTitle());
        wo.setVulnerabilityId(vuln.getId());
        wo.setRemediationReportId(reportId);
        StageRef start = progressStage(workflowVersionId);
        wo.setWorkflowId(workflowId);
        wo.setWorkflowVersionId(workflowVersionId);
        wo.setCurrentStageCode(start.code());
        wo.setDispositionStatus(dispositionFor(start.code(), start.type()));
        wo.setAssigneeId(assigneeId);
        wo.setStatus("ACTIVE");
        wo.setLaunchType(launchType == null ? "MANUAL" : launchType);
        wo.setCreatedBy(actor != null ? actor.getId() : null);
        wo.setCreatedAt(now);
        wo.setUpdatedAt(now);
        WorkOrder saved = workOrderRepository.save(wo);
        addItem(saved.getId(), vuln.getId(), now);
        recordHandler(saved.getId(), "CREATE", actor, null, assigneeId, null, start.code(), "创建处置工单", now);
        if (assigneeId != null) {
            recordHandler(saved.getId(), "ASSIGN", actor, null, assigneeId, null, start.code(), "指定当前处理人", now);
        }
        workOrderChecklistService.generateAndStore(saved, List.of(vuln), actor);
        notifyWorkOrder("WORK_ORDER_NEW", saved.getAssigneeId(), actor, saved, Map.of());
        return saved;
    }

    /** Batch launch: 1 work order with N vulnerability items (no remediation report). */
    @Transactional
    public WorkOrder createBatch(List<Vulnerability> vulns, String title,
                                 Long workflowId, Long workflowVersionId,
                                 SysUser actor, Long preferredAssigneeId) {
        return createBatchForReport(vulns, null, title, workflowId, workflowVersionId, actor, preferredAssigneeId);
    }

    /**
     * @deprecated reportId kept for legacy rows only; new launches pass null.
     */
    @Transactional
    public WorkOrder createBatchForReport(List<Vulnerability> vulns, Long reportId, String title,
                                          Long workflowId, Long workflowVersionId,
                                          SysUser actor, Long preferredAssigneeId) {
        if (vulns == null || vulns.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "没有可纳入工单的漏洞");
        }
        for (Vulnerability v : vulns) {
            assertNoActiveItem(v.getId());
        }
        Vulnerability first = vulns.get(0);
        OffsetDateTime now = OffsetDateTime.now();
        Long assigneeId = preferredAssigneeId != null ? preferredAssigneeId : resolveAssignee(first, actor);

        WorkOrder wo = new WorkOrder();
        wo.setTicketNo(nextTicketNo(now));
        String t = blankToNull(title);
        if (t == null) {
            t = "处置工单 · " + vulns.size() + " 条";
        }
        wo.setTitle(t);
        wo.setVulnerabilityId(first.getId());
        wo.setRemediationReportId(reportId);
        StageRef start = initialStage(workflowVersionId);
        wo.setWorkflowId(workflowId);
        wo.setWorkflowVersionId(workflowVersionId);
        wo.setCurrentStageCode(start.code());
        wo.setDispositionStatus(dispositionFor(start.code(), start.type()));
        wo.setAssigneeId(assigneeId);
        wo.setStatus("ACTIVE");
        wo.setLaunchType("BATCH");
        wo.setCreatedBy(actor != null ? actor.getId() : null);
        wo.setCreatedAt(now);
        wo.setUpdatedAt(now);
        WorkOrder saved = workOrderRepository.save(wo);
        for (Vulnerability v : vulns) {
            addItem(saved.getId(), v.getId(), now);
        }
        recordHandler(saved.getId(), "CREATE", actor, null, assigneeId, null, start.code(),
                "批量发起处置工单（" + vulns.size() + " 条）", now);
        if (assigneeId != null) {
            recordHandler(saved.getId(), "ASSIGN", actor, null, assigneeId, null, start.code(), "指定当前处理人", now);
        }
        workOrderChecklistService.generateAndStore(saved, List.copyOf(vulns), actor);
        notifyWorkOrder("WORK_ORDER_NEW", saved.getAssigneeId(), actor, saved, Map.of());
        return saved;
    }

    private void recordHandler(Long workOrderId, String eventType, SysUser actor,
                               Long fromAssigneeId, Long toAssigneeId,
                               String fromStage, String toStage, String remark, OffsetDateTime at) {
        WorkOrderHandlerLog log = new WorkOrderHandlerLog();
        log.setWorkOrderId(workOrderId);
        log.setEventType(eventType);
        log.setActorId(actor == null ? null : actor.getId());
        log.setFromAssigneeId(fromAssigneeId);
        log.setToAssigneeId(toAssigneeId);
        log.setFromStage(fromStage);
        log.setToStage(toStage);
        log.setRemark(remark);
        log.setCreatedAt(at != null ? at : OffsetDateTime.now());
        handlerLogRepository.save(log);
    }

    private void assertNoActiveItem(Long vulnerabilityId) {
        workOrderRepository.findActiveByItemVulnerabilityId(vulnerabilityId).ifPresent(wo -> {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "漏洞已有活跃工单：" + wo.getTicketNo());
        });
        // Pre-migration fallback: header uniqueness only when the WO has no item rows
        workOrderRepository.findFirstByVulnerabilityIdAndStatus(vulnerabilityId, "ACTIVE").ifPresent(wo -> {
            if (workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId()).isEmpty()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "漏洞已有活跃工单：" + wo.getTicketNo());
            }
        });
    }

    private void addItem(Long workOrderId, Long vulnerabilityId, OffsetDateTime now) {
        WorkOrderItem item = new WorkOrderItem();
        item.setWorkOrderId(workOrderId);
        item.setVulnerabilityId(vulnerabilityId);
        item.setActive(true);
        item.setOutcome("FOLLOW");
        item.setCreatedAt(now);
        workOrderItemRepository.save(item);
    }

    /** Add a vulnerability that has no active work order onto an existing open work order. */
    @Transactional
    public void appendVulnerability(Long workOrderId, Vulnerability vuln, SysUser actor) {
        if (vuln == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞不存在");
        }
        assertNoActiveItem(vuln.getId());
        WorkOrder target = workOrderRepository.findById(workOrderId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "工单不存在"));
        if (!"ACTIVE".equals(target.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单已结束");
        }
        OffsetDateTime now = OffsetDateTime.now();
        addItem(workOrderId, vuln.getId(), now);
        recordHandler(workOrderId, "ASSIGN", actor, null, target.getAssigneeId(),
                null, target.getCurrentStageCode(), "同模块漏洞并入本工单", now);
    }

    /** Move a vulnerability's active work-order item onto another open work order. */
    @Transactional
    public void rehomeActiveItem(Long vulnerabilityId, Long targetWorkOrderId, SysUser actor) {
        WorkOrderItem current = workOrderItemRepository.findFirstByVulnerabilityIdAndActiveTrue(vulnerabilityId)
                .orElse(null);
        if (current == null || Objects.equals(current.getWorkOrderId(), targetWorkOrderId)) {
            return;
        }
        Long sourceId = current.getWorkOrderId();
        current.setActive(false);
        workOrderItemRepository.save(current);
        WorkOrder source = workOrderRepository.findById(sourceId).orElse(null);
        if (source != null) {
            closeIfNoActiveItems(source, actor, "同模块漏洞并入其他工单");
        }
        OffsetDateTime now = OffsetDateTime.now();
        addItem(targetWorkOrderId, vulnerabilityId, now);
        WorkOrder target = workOrderRepository.findById(targetWorkOrderId).orElse(null);
        if (target != null) {
            recordHandler(targetWorkOrderId, "ASSIGN", actor, null, target.getAssigneeId(),
                    null, target.getCurrentStageCode(), "同模块漏洞并入本工单", now);
        }
    }

    public Long resolveAssignee(Vulnerability vuln, SysUser actor) {
        if (vuln.getAppSubsystemId() != null) {
            Long owner = appSubsystemRepository.findById(vuln.getAppSubsystemId())
                    .map(AppSubsystem::getOwnerUserId).orElse(null);
            if (owner != null) {
                return owner;
            }
        }
        if (vuln.getAppSystemId() != null) {
            Long owner = appSystemRepository.findById(vuln.getAppSystemId())
                    .map(AppSystem::getOwnerUserId).orElse(null);
            if (owner != null) {
                return owner;
            }
        }
        return actor != null ? actor.getId() : null;
    }

    @Transactional(readOnly = true)
    public Optional<String> findActiveTicketNo(Long vulnerabilityId) {
        return workOrderRepository.findActiveByItemVulnerabilityId(vulnerabilityId)
                .or(() -> workOrderRepository.findFirstByVulnerabilityIdAndStatus(vulnerabilityId, "ACTIVE"))
                .map(WorkOrder::getTicketNo);
    }

    @Transactional(readOnly = true)
    public Page<Map<String, Object>> listTodos(String view, int page, int size, SysUser user) {
        Pageable pr = PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100));
        String v = view == null ? "TODO" : view.trim().toUpperCase(Locale.ROOT);
        String json = "[" + user.getId() + "]";
        Page<WorkOrder> pg;
        if ("CREATED".equals(v)) {
            pg = workOrderRepository.findByCreatedByOrderByUpdatedAtDesc(user.getId(), pr);
        } else if ("PARTICIPATED".equals(v)) {
            pg = workOrderRepository.findParticipatedByUser(user.getId(), json, pr);
        } else if ("OVERDUE".equals(v)) {
            pg = overdueTodos(user, pr);
        } else if ("SUSPENDED".equals(v)) {
            pg = suspendedTodos(user, pr);
        } else if (("ALL".equals(v) || "ACTIVE".equals(v)) && isPlatformAdmin(user.getId())) {
            pg = workOrderRepository.findByStatusOrderByUpdatedAtDesc("ACTIVE", pr);
        } else {
            pg = workOrderRepository.findTodosForUser(user.getId(), json, pr);
        }
        return pg.map(wo -> toSummary(wo, user));
    }

    /** 与态势「超期工单」同一口径：进行中且创建已超过 7 天。 */
    private Page<WorkOrder> overdueTodos(SysUser user, Pageable pr) {
        OffsetDateTime before = LocalDate.now(ZoneId.of("Asia/Shanghai")).minusDays(7)
                .atStartOfDay().atOffset(ZoneOffset.ofHours(8));
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<WorkOrder> matched = new ArrayList<>();
        for (WorkOrder wo : workOrderRepository.findByStatusAndCreatedAtBeforeOrderByUpdatedAtDesc("ACTIVE", before)) {
            if (wo.isSuspended()) {
                continue;
            }
            if (overdueVisible(wo, scope)) {
                matched.add(wo);
            }
        }
        int start = (int) Math.min(pr.getOffset(), matched.size());
        int end = Math.min(start + pr.getPageSize(), matched.size());
        return new PageImpl<>(matched.subList(start, end), pr, matched.size());
    }

    private boolean overdueVisible(WorkOrder wo, DataScopeService.EffectiveScope scope) {
        if (scope.all()) {
            return true;
        }
        for (WorkOrderItem item : workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId())) {
            Vulnerability vuln = vulnerabilityRepository.findById(item.getVulnerabilityId()).orElse(null);
            if (vuln != null && dataScopeService.isVisible(vuln, scope)) {
                return true;
            }
        }
        Vulnerability primary = wo.getVulnerabilityId() == null ? null
                : vulnerabilityRepository.findById(wo.getVulnerabilityId()).orElse(null);
        return primary != null && dataScopeService.isVisible(primary, scope);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> detail(Long id, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        return toDetail(wo, user);
    }

    /** 下载发起时固化的漏洞整改清单（xlsx）。 */
    @Transactional
    public byte[] downloadChecklist(Long id, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        return workOrderChecklistService.readStored(wo, user);
    }

    public String checklistDownloadFilename(Long id) {
        return workOrderRepository.findById(id)
                .map(workOrderChecklistService::downloadFilename)
                .orElse("漏洞整改清单.xlsx");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> detailByVuln(Long vulnId, SysUser user) {
        WorkOrder wo = workOrderRepository.findActiveByItemVulnerabilityId(vulnId)
                .or(() -> workOrderRepository.findFirstByVulnerabilityIdAndStatus(vulnId, "ACTIVE"))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "无活跃工单"));
        requireVisible(wo, user);
        return toDetail(wo, user);
    }

    @Transactional
    public Map<String, Object> transition(Long id, WorkOrderTransitionRequest req, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，请先完成审批或驳回");
        }
        assertNotSuspended(wo);
        if (req == null || req.getToStage() == null || req.getToStage().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请指定目标阶段 toStage");
        }
        String toStage = req.getToStage().trim();
        JsonNode transition = findTransition(wo, wo.getCurrentStageCode(), toStage);
        if (transition == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "当前阶段不可流转至 " + toStage);
        }
        assertRoleAllowed(user.getId(), transition.path("allowedRoleCodes"));
        String type = text(transition, "type");
        if (type == null) {
            type = "FORWARD";
        }
        String remark = blankToNull(req.getRemark());
        String remarkReq = text(transition, "remarkRequired");
        if ("REQUIRED".equalsIgnoreCase(remarkReq) && remark == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该流转须填写备注");
        }
        assertAttachmentReady(wo, transition);
        saveItemOutcomes(wo, req.getItemOutcomes());

        Map<String, Object> fpWait = submitFalsePositiveApprovalIfNeeded(
                wo, transition, toStage, type, remark, user);
        if (fpWait != null) {
            return fpWait;
        }

        if (transition.path("approvalRequired").asBoolean(false)) {
            WorkOrderApproval approval = createPendingApproval(wo, transition, type, remark, user);
            wo.setPendingApprovalId(approval.getId());
            wo.setUpdatedAt(OffsetDateTime.now());
            workOrderRepository.save(wo);
            notifyApprovalPending(wo, approval, user, remark);
            Map<String, Object> out = toDetail(wo, user);
            out.put("pendingApproval", true);
            out.put("message", "已提交审批，等待审批人处理");
            return out;
        }

        WorkOrder splitTo = prepareItemsForTransition(wo, type, remark, user, true);
        if ("CLOSED".equals(wo.getStatus())) {
            return detailWithSplit(wo, user, splitTo, "子项已全部处理，工单已结束");
        }
        applyStageChange(wo, toStage, type, remark, user, "TRANSITION",
                "流程流转 " + wo.getCurrentStageCode() + " → " + toStage);
        return detailWithSplit(wo, user, splitTo, null);
    }

    @Transactional
    public Map<String, Object> applyItemOutcomes(Long id, WorkOrderItemOutcomesRequest req, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，暂不可改子项结论");
        }
        assertNotSuspended(wo);
        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人或管理员可改子项结论");
        }
        saveItemOutcomes(wo, req == null ? null : req.getItems());
        String remark = req == null ? null : blankToNull(req.getRemark());
        Map<String, Object> fpWait = submitFalsePositiveApprovalIfNeeded(
                wo, null, wo.getCurrentStageCode(), "FORWARD", remark, user);
        if (fpWait != null) {
            return fpWait;
        }
        prepareItemsForTransition(wo, "BACKWARD", remark, user, false);
        Map<String, Object> out = toDetail(wo, user);
        out.put("message", "CLOSED".equals(wo.getStatus()) ? "子项已处理，工单已结束" : "已应用子项结论");
        return out;
    }

    @Transactional
    public Map<String, Object> reassign(Long id, WorkOrderReassignRequest req, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，暂不可转派");
        }
        assertNotSuspended(wo);
        JsonNode stage = findStage(wo, wo.getCurrentStageCode());
        if (stage != null && !stage.path("allowReassign").asBoolean(true)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "当前阶段不允许转派");
        }
        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前负责人或管理员可转派");
        }
        if (req == null || req.getAssigneeId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请指定新负责人");
        }
        SysUser target = sysUserRepository.findById(req.getAssigneeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "目标用户不存在"));
        Long from = wo.getAssigneeId();
        wo.setAssigneeId(target.getId());
        wo.setUpdatedAt(OffsetDateTime.now());
        workOrderRepository.save(wo);

        String remark = blankToNull(req.getRemark());
        if (remark == null) {
            remark = "转派给 " + UserLabels.format(target);
        }
        recordHandler(wo.getId(), "REASSIGN", user, from, target.getId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(), remark, OffsetDateTime.now());
        for (Vulnerability vuln : loadActiveVulns(wo)) {
            vulnManagementService.recordWorkOrderEvent(
                    vuln, wo.getDispositionStatus(), wo.getDispositionStatus(),
                    "REASSIGN", "转派工单", remark, user, wo.getCurrentStageCode(),
                    wo.getWorkflowVersionId());
        }
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("newAssigneeName", Optional.ofNullable(UserLabels.format(target)).orElse(""));
        extra.put("remark", remark);
        extra.put("remarkLine", remarkLine(remark));
        notifyWorkOrder("WORK_ORDER_REASSIGN", target.getId(), user, wo, extra);
        if (from != null && !from.equals(target.getId())) {
            notifyWorkOrder("WORK_ORDER_REASSIGN_FROM", from, user, wo, extra);
        }
        Map<String, Object> out = toDetail(wo, user);
        out.put("previousAssigneeId", from);
        return out;
    }

    @Transactional
    public Map<String, Object> approve(Long id, WorkOrderApprovalDecisionRequest req, SysUser user) {
        return decideApproval(id, true, req, user);
    }

    @Transactional
    public Map<String, Object> reject(Long id, WorkOrderApprovalDecisionRequest req, SysUser user) {
        return decideApproval(id, false, req, user);
    }

    private Map<String, Object> decideApproval(Long id, boolean approved, WorkOrderApprovalDecisionRequest req,
                                               SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "当前无待审批流转");
        }
        WorkOrderApproval approval = approvalRepository.findById(wo.getPendingApprovalId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "审批单不存在"));
        if (!"PENDING".equals(approval.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "审批已结束");
        }
        List<Long> approvers = approval.getApproverUserIds() == null ? List.of() : approval.getApproverUserIds();
        if (!approvers.contains(user.getId()) && !isPlatformAdmin(user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "您不在审批人列表中");
        }

        OffsetDateTime now = OffsetDateTime.now();
        String decisionRemark = req == null ? null : blankToNull(req.getRemark());
        if (!approved) {
            approval.setStatus("REJECTED");
            approval.setDecidedBy(user.getId());
            approval.setDecidedAt(now);
            approval.setDecisionRemark(decisionRemark);
            approvalRepository.save(approval);
            wo.setPendingApprovalId(null);
            wo.setUpdatedAt(now);
            workOrderRepository.save(wo);

            String rejectRemark = decisionRemark != null
                    ? decisionRemark
                    : ("驳回 " + approval.getFromStage() + " → " + approval.getToStage());
            recordHandler(wo.getId(), "APPROVAL_REJECT", user, wo.getAssigneeId(), wo.getAssigneeId(),
                    approval.getFromStage(), approval.getToStage(), rejectRemark, now);
            for (Vulnerability vuln : loadActiveVulns(wo)) {
                vulnManagementService.recordWorkOrderEvent(
                        vuln, wo.getDispositionStatus(), wo.getDispositionStatus(),
                        "APPROVAL_REJECTED", "审批驳回", rejectRemark,
                        user, wo.getCurrentStageCode(), wo.getWorkflowVersionId());
            }
            notifyApprovalResult(wo, approval, user, false, decisionRemark);
            return toDetail(wo, user);
        }

        List<Long> approvedIds = new ArrayList<>(
                approval.getApprovedUserIds() == null ? List.of() : approval.getApprovedUserIds());
        if (!approvedIds.contains(user.getId())) {
            approvedIds.add(user.getId());
        }
        approval.setApprovedUserIds(approvedIds);

        List<Long> countersign = approval.getCountersignUserIds() == null ? List.of() : approval.getCountersignUserIds();
        Set<Long> approvedSet = new HashSet<>(approvedIds);
        Set<Long> original = new LinkedHashSet<>(approvers);
        original.removeAll(countersign);
        boolean originalDone;
        if (original.isEmpty()) {
            originalDone = true;
        } else if ("ALL".equalsIgnoreCase(approval.getApprovalMode())) {
            originalDone = approvedSet.containsAll(original);
        } else {
            boolean adminVote = isPlatformAdmin(user.getId())
                    && approvedSet.contains(user.getId())
                    && !countersign.contains(user.getId());
            originalDone = original.stream().anyMatch(approvedSet::contains) || adminVote;
        }
        boolean countersignDone = approvedSet.containsAll(countersign);
        boolean done = originalDone && countersignDone;
        if (!done) {
            approvalRepository.save(approval);
            Map<String, Object> out = toDetail(wo, user);
            out.put("message", countersignDone ? "已记录您的同意，等待其他审批人" : "已记录您的同意，等待加签人");
            return out;
        }

        approval.setStatus("APPROVED");
        approval.setDecidedBy(user.getId());
        approval.setDecidedAt(now);
        approval.setDecisionRemark(decisionRemark);
        approvalRepository.save(approval);
        wo.setPendingApprovalId(null);
        workOrderRepository.save(wo);

        String remark = decisionRemark;
        if (remark == null) {
            remark = approval.getRemark();
        }
        WorkOrder splitTo = prepareItemsForTransition(wo, approval.getTransitionType(), remark, user, true);
        if (!"CLOSED".equals(wo.getStatus())
                && approval.getToStage() != null
                && !approval.getToStage().equals(wo.getCurrentStageCode())) {
            applyStageChange(wo, approval.getToStage(), approval.getTransitionType(), remark, user,
                    "APPROVAL_PASSED",
                    "审批通过 " + approval.getFromStage() + " → " + approval.getToStage());
        }
        recordHandler(wo.getId(), "APPROVAL_PASS", user, wo.getAssigneeId(), wo.getAssigneeId(),
                approval.getFromStage(), approval.getToStage(),
                remark != null ? remark : "审批通过", OffsetDateTime.now());
        notifyApprovalResult(wo, approval, user, true, decisionRemark);
        return detailWithSplit(wo, user, splitTo, null);
    }

    private void applyStageChange(WorkOrder wo, String toStage, String transitionType, String remark,
                                  SysUser user, String actionCode, String actionTitle) {
        JsonNode stageNode = findStage(wo, toStage);
        String stageType = stageNode == null ? "IN_PROGRESS" : text(stageNode, "type");
        if (stageType == null) {
            stageType = "IN_PROGRESS";
        }
        String fromDisp = wo.getDispositionStatus();
        String toDisp = dispositionFromStage(toStage, stageType);
        boolean markFp = "FALSE_POSITIVE".equals(toStage) || "ABNORMAL_TERMINAL".equals(stageType);
        boolean terminal = "TERMINAL".equals(stageType) || "ABNORMAL_TERMINAL".equals(stageType);

        List<Vulnerability> vulns = loadActiveVulns(wo);
        if (vulns.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "关联漏洞不存在");
        }

        String fromStage = wo.getCurrentStageCode();
        wo.setCurrentStageCode(toStage);
        wo.setDispositionStatus(toDisp);
        OffsetDateTime now = OffsetDateTime.now();
        wo.setUpdatedAt(now);
        if (terminal) {
            wo.setStatus("CLOSED");
            wo.setClosedAt(now);
        }
        workOrderRepository.save(wo);

        recordHandler(wo.getId(), "TRANSITION", user, wo.getAssigneeId(), wo.getAssigneeId(),
                fromStage, toStage, remark, now);

        for (Vulnerability vuln : vulns) {
            vulnManagementService.applyFromWorkOrder(
                    vuln, fromDisp, toDisp, actionCode, actionTitle, remark, user,
                    toStage, wo.getWorkflowVersionId(), markFp, terminal);
        }
        if (terminal) {
            deactivateItems(wo.getId());
        } else {
            autoAssignForStage(wo, toStage, user, now);
        }
    }

    /** 进入新阶段后，把当前处理人换成该阶段下一步能办理的人，待办才会落到对方账号。 */
    private void autoAssignForStage(WorkOrder wo, String stageCode, SysUser actor, OffsetDateTime now) {
        Long next = resolveHandlerForStage(wo, stageCode);
        if (next == null || Objects.equals(next, wo.getAssigneeId())) {
            return;
        }
        Long from = wo.getAssigneeId();
        wo.setAssigneeId(next);
        wo.setUpdatedAt(now);
        workOrderRepository.save(wo);
        String stageName = Optional.ofNullable(findStage(wo, stageCode))
                .map(s -> text(s, "name"))
                .orElse(stageCode);
        recordHandler(wo.getId(), "AUTO_ASSIGN", actor, from, next, stageCode, stageCode,
                "进入「" + stageName + "」，自动指定当前处理人", now);
        for (Vulnerability vuln : loadActiveVulns(wo)) {
            vulnManagementService.recordWorkOrderEvent(
                    vuln, wo.getDispositionStatus(), wo.getDispositionStatus(),
                    "AUTO_ASSIGN", "自动指定处理人",
                    "进入阶段「" + stageName + "」", actor, stageCode, wo.getWorkflowVersionId());
        }
    }

    private Long resolveHandlerForStage(WorkOrder wo, String stageCode) {
        StageHandlerPolicy policy = stageHandlerPolicy(wo, stageCode);
        if (policy.unrestricted() || policy.roleCodes().isEmpty()) {
            return wo.getAssigneeId();
        }
        List<Long> preferred = usersWithRoles(policy.preferredRoleCodes());
        List<Long> pool = preferred.isEmpty() ? usersWithRoles(policy.roleCodes()) : preferred;
        if (pool.isEmpty()) {
            return wo.getAssigneeId();
        }
        Long previous = lastAssigneeForStage(wo.getId(), stageCode);
        if (previous != null && pool.contains(previous)) {
            return previous;
        }
        if (wo.getAssigneeId() != null && pool.contains(wo.getAssigneeId())) {
            return wo.getAssigneeId();
        }
        return pool.get(0);
    }

    private StageHandlerPolicy stageHandlerPolicy(WorkOrder wo, String stageCode) {
        JsonNode snap = loadSnapshot(wo);
        if (snap == null || !snap.path("transitions").isArray()) {
            return new StageHandlerPolicy(true, Set.of());
        }
        List<JsonNode> outgoing = new ArrayList<>();
        List<JsonNode> forward = new ArrayList<>();
        for (JsonNode t : snap.path("transitions")) {
            if (!stageCode.equals(text(t, "from"))) {
                continue;
            }
            outgoing.add(t);
            String type = text(t, "type");
            if (type == null || type.isBlank() || "FORWARD".equalsIgnoreCase(type)) {
                forward.add(t);
            }
        }
        List<JsonNode> use = forward.isEmpty() ? outgoing : forward;
        if (use.isEmpty()) {
            return new StageHandlerPolicy(true, Set.of());
        }
        LinkedHashSet<String> roles = new LinkedHashSet<>();
        for (JsonNode t : use) {
            JsonNode allowed = t.path("allowedRoleCodes");
            if (!allowed.isArray() || allowed.size() == 0) {
                return new StageHandlerPolicy(true, Set.of());
            }
            for (JsonNode r : allowed) {
                String c = r.asText(null);
                if (c != null && !c.isBlank()) {
                    roles.add(c.trim());
                }
            }
        }
        return new StageHandlerPolicy(false, roles);
    }

    private record StageHandlerPolicy(boolean unrestricted, Set<String> roleCodes) {
        List<String> preferredRoleCodes() {
            List<String> pref = roleCodes.stream()
                    .filter(c -> !"PLATFORM_ADMIN".equals(c))
                    .toList();
            return pref.isEmpty() ? List.copyOf(roleCodes) : pref;
        }
    }

    private Long lastAssigneeForStage(Long workOrderId, String stageCode) {
        Long last = null;
        for (WorkOrderHandlerLog h : handlerLogRepository.findByWorkOrderIdOrderByCreatedAtAscIdAsc(workOrderId)) {
            if (h.getToAssigneeId() == null || stageCode == null) {
                continue;
            }
            String et = h.getEventType();
            boolean assignLike = "CREATE".equals(et) || "ASSIGN".equals(et)
                    || "REASSIGN".equals(et) || "AUTO_ASSIGN".equals(et);
            if (assignLike && stageCode.equals(h.getToStage())) {
                last = h.getToAssigneeId();
            }
        }
        return last;
    }

    private List<Long> usersWithRoles(Collection<String> roleCodes) {
        LinkedHashSet<Long> ids = new LinkedHashSet<>();
        if (roleCodes == null) {
            return List.of();
        }
        for (String code : roleCodes) {
            roleRepository.findByCode(code).ifPresent(role -> {
                for (UserRole ur : userRoleRepository.findByRoleId(role.getId())) {
                    sysUserRepository.findById(ur.getUserId()).ifPresent(u -> {
                        if ("ACTIVE".equals(u.getStatus())) {
                            ids.add(u.getId());
                        }
                    });
                }
            });
        }
        return ids.stream().sorted().toList();
    }

    private List<Vulnerability> loadActiveVulns(WorkOrder wo) {
        List<WorkOrderItem> items = workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId());
        List<Vulnerability> out = new ArrayList<>();
        if (!items.isEmpty()) {
            for (WorkOrderItem item : items) {
                vulnerabilityRepository.findById(item.getVulnerabilityId()).ifPresent(out::add);
            }
            return out;
        }
        vulnerabilityRepository.findById(wo.getVulnerabilityId()).ifPresent(out::add);
        return out;
    }

    private void deactivateItems(Long workOrderId) {
        for (WorkOrderItem item : workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(workOrderId)) {
            item.setActive(false);
            workOrderItemRepository.save(item);
        }
    }

    private static final Set<String> ITEM_OUTCOMES = Set.of(
            "FOLLOW", "DEFER", "CLOSE_NOW", "FALSE_POSITIVE", "ACCEPTED");

    private void saveItemOutcomes(WorkOrder wo, List<WorkOrderItemOutcomesRequest.ItemOutcome> outcomes) {
        if (outcomes == null || outcomes.isEmpty()) {
            return;
        }
        Map<Long, WorkOrderItem> byId = workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId()).stream()
                .collect(Collectors.toMap(WorkOrderItem::getId, it -> it, (a, b) -> a));
        for (WorkOrderItemOutcomesRequest.ItemOutcome row : outcomes) {
            if (row == null || row.getItemId() == null) {
                continue;
            }
            WorkOrderItem item = byId.get(row.getItemId());
            if (item == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "子项不属于本工单：" + row.getItemId());
            }
            if (!item.isActive()) {
                continue;
            }
            item.setOutcome(normalizeOutcome(row.getOutcome()));
            workOrderItemRepository.save(item);
        }
    }

    /**
     * Apply CLOSE_NOW / FP / ACCEPTED immediately. On forward/abnormal, split DEFER into a follow-up WO.
     * @return follow-up work order if split, otherwise null
     */
    private WorkOrder prepareItemsForTransition(WorkOrder wo, String transitionType, String remark,
                                                SysUser user, boolean splitDefer) {
        applyImmediateItemOutcomes(wo, user, remark);
        WorkOrder followUp = null;
        boolean forward = "FORWARD".equalsIgnoreCase(transitionType)
                || "ABNORMAL".equalsIgnoreCase(transitionType);
        if (splitDefer && forward) {
            List<WorkOrderItem> active = workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId());
            List<WorkOrderItem> defer = new ArrayList<>();
            List<WorkOrderItem> follow = new ArrayList<>();
            for (WorkOrderItem it : active) {
                if ("DEFER".equals(lenientOutcome(it.getOutcome()))) {
                    defer.add(it);
                } else {
                    follow.add(it);
                }
            }
            if (!defer.isEmpty() && follow.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "没有可随工单推进的漏洞。请至少将一条设为「随工单推进」，或先点「应用子项结论」关闭已完成项。");
            }
            if (!defer.isEmpty()) {
                followUp = splitDeferredItems(wo, defer, user, remark);
            }
        }
        closeIfNoActiveItems(wo, user, remark);
        return followUp;
    }

    private void applyImmediateItemOutcomes(WorkOrder wo, SysUser user, String remark) {
        List<WorkOrderItem> active = workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId());
        int closed = 0;
        for (WorkOrderItem it : active) {
            String o = lenientOutcome(it.getOutcome());
            if ("FOLLOW".equals(o) || "DEFER".equals(o)) {
                continue;
            }
            Vulnerability vuln = vulnerabilityRepository.findById(it.getVulnerabilityId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "关联漏洞不存在"));
            boolean fp = "FALSE_POSITIVE".equals(o);
            boolean ra = "ACCEPTED".equals(o);
            String actionTitle = fp ? "子项关闭·误报" : (ra ? "子项关闭·风险接受" : "子项关闭·已修复");
            vulnManagementService.applyFromWorkOrder(
                    vuln, vuln.getDispositionStatus(), "CLOSED", "ITEM_CLOSE", actionTitle, remark, user,
                    wo.getCurrentStageCode(), wo.getWorkflowVersionId(), fp, ra, true);
            it.setActive(false);
            workOrderItemRepository.save(it);
            closed++;
        }
        if (closed > 0) {
            String note = "本单关闭 " + closed + " 条";
            if (remark != null) {
                note = remark + "；" + note;
            }
            recordHandler(wo.getId(), "ITEM_CLOSE", user, wo.getAssigneeId(), wo.getAssigneeId(),
                    wo.getCurrentStageCode(), wo.getCurrentStageCode(), note, OffsetDateTime.now());
        }
    }

    private WorkOrder splitDeferredItems(WorkOrder wo, List<WorkOrderItem> defer, SysUser user, String remark) {
        workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId()).stream()
                .filter(it -> !"DEFER".equals(lenientOutcome(it.getOutcome())))
                .findFirst()
                .ifPresent(keep -> {
                    wo.setVulnerabilityId(keep.getVulnerabilityId());
                    wo.setUpdatedAt(OffsetDateTime.now());
                    workOrderRepository.save(wo);
                });

        List<Vulnerability> vulns = new ArrayList<>();
        for (WorkOrderItem it : defer) {
            Vulnerability v = vulnerabilityRepository.findById(it.getVulnerabilityId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "关联漏洞不存在"));
            vulns.add(v);
            it.setActive(false);
            it.setOutcome("DEFER");
        }
        // Unique active-item constraint: deactivate source rows before creating the follow-up WO
        workOrderItemRepository.saveAll(defer);

        String title = wo.getTicketNo() + " · 未完成 " + defer.size() + " 条";
        WorkOrder follow = createBatchForReport(
                vulns, wo.getRemediationReportId(), title,
                wo.getWorkflowId(), wo.getWorkflowVersionId(), user, wo.getAssigneeId());
        follow.setLaunchType("SPLIT");
        follow.setSplitFromWorkOrderId(wo.getId());
        workOrderRepository.save(follow);

        for (WorkOrderItem it : defer) {
            it.setSplitToWorkOrderId(follow.getId());
        }
        workOrderItemRepository.saveAll(defer);

        OffsetDateTime now = OffsetDateTime.now();
        String note = "拆出后续工单 " + follow.getTicketNo() + "（" + defer.size() + " 条未完成）";
        if (remark != null) {
            note = remark + "；" + note;
        }
        recordHandler(wo.getId(), "SPLIT_OUT", user, wo.getAssigneeId(), wo.getAssigneeId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(), note, now);
        recordHandler(follow.getId(), "SPLIT_IN", user, null, follow.getAssigneeId(),
                null, follow.getCurrentStageCode(), "由 " + wo.getTicketNo() + " 拆出", now);
        return follow;
    }

    private void closeIfNoActiveItems(WorkOrder wo, SysUser user, String remark) {
        List<WorkOrderItem> remaining = workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId());
        if (!remaining.isEmpty()) {
            Long header = remaining.get(0).getVulnerabilityId();
            if (!Objects.equals(wo.getVulnerabilityId(), header)) {
                wo.setVulnerabilityId(header);
            }
            wo.setUpdatedAt(OffsetDateTime.now());
            workOrderRepository.save(wo);
            return;
        }
        if ("CLOSED".equals(wo.getStatus())) {
            return;
        }
        OffsetDateTime now = OffsetDateTime.now();
        String fromStage = wo.getCurrentStageCode();
        String toStage = resolveTerminalStageCode(wo);
        wo.setStatus("CLOSED");
        wo.setDispositionStatus("CLOSED");
        wo.setCurrentStageCode(toStage);
        wo.setClosedAt(now);
        wo.setUpdatedAt(now);
        workOrderRepository.save(wo);
        String note = "子项已全部处理，工单结束";
        if (remark != null) {
            note = remark + "；" + note;
        }
        recordHandler(wo.getId(), "ITEM_CLOSE", user, wo.getAssigneeId(), wo.getAssigneeId(),
                fromStage, toStage, note, now);
    }

    private Map<String, Object> detailWithSplit(WorkOrder wo, SysUser user, WorkOrder splitTo, String message) {
        Map<String, Object> out = toDetail(wo, user);
        if (splitTo != null) {
            out.put("splitToWorkOrderId", splitTo.getId());
            out.put("splitToTicketNo", splitTo.getTicketNo());
            String splitMsg = "已拆出后续工单 " + splitTo.getTicketNo();
            out.put("message", message == null || message.isBlank() ? splitMsg : message + "；" + splitMsg);
        } else if (message != null && !message.isBlank()) {
            out.put("message", message);
        }
        return out;
    }

    private static String normalizeOutcome(String raw) {
        String o = lenientOutcome(raw);
        if (!ITEM_OUTCOMES.contains(o)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无效的子项结论: " + raw);
        }
        return o;
    }

    private static String lenientOutcome(String raw) {
        if (raw == null || raw.isBlank()) {
            return "FOLLOW";
        }
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    private boolean hasActiveOutcome(WorkOrder wo, String outcome) {
        for (WorkOrderItem it : workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId())) {
            if (outcome.equals(lenientOutcome(it.getOutcome()))) {
                return true;
            }
        }
        return false;
    }

    private JsonNode findFalsePositiveTransition(WorkOrder wo) {
        JsonNode snap = loadSnapshot(wo);
        if (snap == null || !snap.path("transitions").isArray()) {
            return null;
        }
        String from = wo.getCurrentStageCode();
        JsonNode fallback = null;
        for (JsonNode t : snap.path("transitions")) {
            if (!from.equals(text(t, "from"))) {
                continue;
            }
            String to = text(t, "to");
            if ("FALSE_POSITIVE".equals(to)) {
                return t;
            }
            JsonNode stage = findStage(wo, to);
            if (stage != null && "ABNORMAL_TERMINAL".equals(text(stage, "type"))) {
                String name = text(stage, "name");
                if (name != null && name.contains("误报")) {
                    return t;
                }
                if (fallback == null) {
                    fallback = t;
                }
            }
        }
        return fallback;
    }

    private JsonNode falsePositiveApprovalSpec(WorkOrder wo, String intendedToStage) {
        JsonNode configured = findFalsePositiveTransition(wo);
        if (configured != null) {
            return configured;
        }
        ObjectNode n = objectMapper.createObjectNode();
        n.put("to", intendedToStage);
        n.put("approvalRequired", true);
        n.put("approvalMode", "ANY");
        n.put("remarkRequired", "REQUIRED");
        n.putArray("approverRoleCodes").add("PLATFORM_ADMIN");
        n.putArray("approverUserIds");
        return n;
    }

    /**
     * 子项标误报时：若目标流转本身不审批，则按流程「误报」边（或默认管理员）先送审。
     * @return 已提交审批的详情；不需要则 null
     */
    private Map<String, Object> submitFalsePositiveApprovalIfNeeded(
            WorkOrder wo, JsonNode currentTransition, String intendedToStage,
            String type, String remark, SysUser user) {
        if (!hasActiveOutcome(wo, "FALSE_POSITIVE")) {
            return null;
        }
        if (currentTransition != null && currentTransition.path("approvalRequired").asBoolean(false)) {
            return null;
        }
        JsonNode spec = falsePositiveApprovalSpec(wo, intendedToStage);
        if (!spec.path("approvalRequired").asBoolean(true)) {
            return null;
        }
        if ("REQUIRED".equalsIgnoreCase(text(spec, "remarkRequired")) && remark == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "误报须填写备注");
        }
        JsonNode used = spec;
        if (spec.isObject()) {
            ObjectNode copy = spec.deepCopy();
            copy.put("to", intendedToStage);
            used = copy;
        }
        WorkOrderApproval approval = createPendingApproval(wo, used, type, remark, user);
        wo.setPendingApprovalId(approval.getId());
        wo.setUpdatedAt(OffsetDateTime.now());
        workOrderRepository.save(wo);
        notifyApprovalPending(wo, approval, user, remark);
        Map<String, Object> out = toDetail(wo, user);
        out.put("pendingApproval", true);
        out.put("message", "误报已提交审批，通过后才会关闭对应漏洞");
        return out;
    }

    private WorkOrderApproval createPendingApproval(WorkOrder wo, JsonNode transition, String type,
                                                    String remark, SysUser user) {
        List<Long> approverIds = resolveApprovers(transition);
        if (approverIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未解析到审批人，请检查流程配置");
        }
        WorkOrderApproval a = new WorkOrderApproval();
        a.setWorkOrderId(wo.getId());
        a.setFromStage(wo.getCurrentStageCode());
        a.setToStage(text(transition, "to"));
        a.setTransitionType(type);
        a.setStatus("PENDING");
        String mode = text(transition, "approvalMode");
        a.setApprovalMode(mode == null || mode.isBlank() ? "ANY" : mode);
        a.setRemark(remark);
        a.setApproverUserIds(approverIds);
        a.setApprovedUserIds(new ArrayList<>());
        a.setCountersignUserIds(new ArrayList<>());
        a.setCreatedBy(user.getId());
        a.setCreatedAt(OffsetDateTime.now());
        return approvalRepository.save(a);
    }

    private List<Long> resolveApprovers(JsonNode transition) {
        LinkedHashSet<Long> ids = new LinkedHashSet<>();
        JsonNode users = transition.path("approverUserIds");
        if (users.isArray()) {
            for (JsonNode n : users) {
                if (n.isNumber()) {
                    ids.add(n.asLong());
                }
            }
        }
        JsonNode roles = transition.path("approverRoleCodes");
        if (roles.isArray()) {
            for (JsonNode n : roles) {
                String code = n.asText(null);
                if (code == null || code.isBlank()) {
                    continue;
                }
                roleRepository.findByCode(code.trim()).ifPresent(role -> {
                    for (UserRole ur : userRoleRepository.findByRoleId(role.getId())) {
                        ids.add(ur.getUserId());
                    }
                });
            }
        }
        return new ArrayList<>(ids);
    }

    private JsonNode findTransition(WorkOrder wo, String from, String to) {
        JsonNode snap = loadSnapshot(wo);
        if (snap == null) {
            return null;
        }
        JsonNode transitions = snap.path("transitions");
        if (!transitions.isArray()) {
            return null;
        }
        for (JsonNode t : transitions) {
            if (from.equals(text(t, "from")) && to.equals(text(t, "to"))) {
                return t;
            }
        }
        return null;
    }

    /**
     * 子项全部关闭会结束工单，但不一定走过 VERIFIED→CLOSED。
     * 已结束工单对外展示终点阶段，避免「状态已关闭、阶段仍停在修复中」。
     */
    private String effectiveStageCode(WorkOrder wo) {
        String current = wo.getCurrentStageCode();
        if (!"CLOSED".equals(wo.getStatus())) {
            return current;
        }
        JsonNode cur = current == null ? null : findStage(wo, current);
        String type = cur == null ? null : text(cur, "type");
        if ("TERMINAL".equals(type) || "ABNORMAL_TERMINAL".equals(type)) {
            return current;
        }
        return resolveTerminalStageCode(wo);
    }

    private String resolveTerminalStageCode(WorkOrder wo) {
        JsonNode snap = loadSnapshot(wo);
        if (snap == null || !snap.path("stages").isArray()) {
            return currentOrClosed(wo);
        }
        String anyTerminal = null;
        List<JsonNode> nodes = new ArrayList<>();
        snap.path("stages").forEach(nodes::add);
        nodes.sort(Comparator.comparingInt(n -> n.path("sortOrder").asInt(0)));
        for (JsonNode n : nodes) {
            String code = text(n, "code");
            if (code == null || code.isBlank()) {
                continue;
            }
            if ("TERMINAL".equals(text(n, "type"))) {
                if ("CLOSED".equals(code)) {
                    return code;
                }
                if (anyTerminal == null) {
                    anyTerminal = code;
                }
            }
        }
        return anyTerminal != null ? anyTerminal : currentOrClosed(wo);
    }

    private static String currentOrClosed(WorkOrder wo) {
        String current = wo.getCurrentStageCode();
        return current == null || current.isBlank() ? "CLOSED" : current;
    }

    private JsonNode findStage(WorkOrder wo, String code) {
        if (code == null || code.isBlank()) {
            return null;
        }
        JsonNode snap = loadSnapshot(wo);
        if (snap == null) {
            return null;
        }
        JsonNode stages = snap.path("stages");
        if (!stages.isArray()) {
            return null;
        }
        for (JsonNode s : stages) {
            if (code.equals(text(s, "code"))) {
                return s;
            }
        }
        return null;
    }

    private JsonNode loadSnapshot(WorkOrder wo) {
        if (wo.getWorkflowVersionId() == null) {
            return null;
        }
        return workflowVersionRepository.findById(wo.getWorkflowVersionId())
                .map(v -> {
                    try {
                        return objectMapper.readTree(v.getSnapshotJson());
                    } catch (Exception e) {
                        return null;
                    }
                }).orElse(null);
    }

    private List<Map<String, Object>> availableTransitions(WorkOrder wo, SysUser user) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!"ACTIVE".equals(wo.getStatus()) || wo.getPendingApprovalId() != null) {
            return out;
        }
        JsonNode snap = loadSnapshot(wo);
        if (snap == null) {
            return out;
        }
        Set<String> myRoles = roleCodesOf(user.getId());
        boolean admin = myRoles.contains("PLATFORM_ADMIN");
        JsonNode transitions = snap.path("transitions");
        if (!transitions.isArray()) {
            return out;
        }
        for (JsonNode t : transitions) {
            if (!wo.getCurrentStageCode().equals(text(t, "from"))) {
                continue;
            }
            String trigger = text(t, "trigger");
            if (trigger != null && !"MANUAL".equalsIgnoreCase(trigger)
                    && !"RESCAN_PASS".equalsIgnoreCase(trigger)
                    && !"RESCAN_FAIL".equalsIgnoreCase(trigger)) {
                continue;
            }
            JsonNode allowed = t.path("allowedRoleCodes");
            if (allowed.isArray() && allowed.size() > 0 && !admin) {
                boolean ok = false;
                for (JsonNode r : allowed) {
                    if (myRoles.contains(r.asText())) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) {
                    continue;
                }
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("from", text(t, "from"));
            row.put("to", text(t, "to"));
            row.put("type", text(t, "type"));
            row.put("approvalRequired", t.path("approvalRequired").asBoolean(false));
            row.put("remarkRequired", text(t, "remarkRequired"));
            row.put("attachmentRequired", text(t, "attachmentRequired"));
            JsonNode toStage = findStage(wo, text(t, "to"));
            row.put("toName", toStage == null ? text(t, "to") : text(toStage, "name"));
            out.add(row);
        }
        return out;
    }

    private void assertRoleAllowed(Long userId, JsonNode allowedRoleCodes) {
        if (allowedRoleCodes == null || !allowedRoleCodes.isArray() || allowedRoleCodes.size() == 0) {
            return;
        }
        if (isPlatformAdmin(userId)) {
            return;
        }
        Set<String> mine = roleCodesOf(userId);
        for (JsonNode r : allowedRoleCodes) {
            if (mine.contains(r.asText())) {
                return;
            }
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "当前角色无权执行该流转");
    }

    private Set<String> roleCodesOf(Long userId) {
        List<UserRole> links = userRoleRepository.findByUserId(userId);
        if (links.isEmpty()) {
            return Set.of();
        }
        Map<Long, String> codeById = roleRepository.findAll().stream()
                .collect(Collectors.toMap(Role::getId, Role::getCode, (a, b) -> a));
        Set<String> out = new HashSet<>();
        for (UserRole ur : links) {
            String c = codeById.get(ur.getRoleId());
            if (c != null) {
                out.add(c);
            }
        }
        return out;
    }

    private boolean isPlatformAdmin(Long userId) {
        return roleCodesOf(userId).contains("PLATFORM_ADMIN");
    }

    private boolean isAssigneeOrAdmin(WorkOrder wo, Long userId) {
        return Objects.equals(wo.getAssigneeId(), userId) || isPlatformAdmin(userId);
    }

    private WorkOrder requireVisible(Long id, SysUser user) {
        WorkOrder wo = workOrderRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "工单不存在"));
        requireVisible(wo, user);
        return wo;
    }

    private void requireVisible(WorkOrder wo, SysUser user) {
        // 当前处理人 / 创建人 / 审批相关人可看工单，避免「待办能进详情却报不存在」
        if (isWorkOrderParticipant(wo, user.getId())) {
            return;
        }
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<Vulnerability> vulns = loadActiveVulns(wo);
        if (vulns.isEmpty()) {
            vulnerabilityRepository.findById(wo.getVulnerabilityId()).ifPresent(vulns::add);
        }
        boolean visible = vulns.stream().anyMatch(v -> dataScopeService.isVisible(v, scope));
        if (!visible) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "工单不存在");
        }
    }

    /**
     * 工单处理人 / 创建人 / 审批人可查看关联漏洞详情，
     * 避免「待办能开工单、点漏洞详情却报不存在」。
     */
    public boolean userCanAccessVulnerabilityViaWorkOrder(Long vulnId, SysUser user) {
        if (vulnId == null || user == null || user.getId() == null) {
            return false;
        }
        List<Long> woIds = workOrderItemRepository.findWorkOrderIdsByVulnerabilityId(vulnId);
        for (Long woId : woIds) {
            WorkOrder wo = workOrderRepository.findById(woId).orElse(null);
            if (wo != null && isWorkOrderParticipant(wo, user.getId())) {
                return true;
            }
        }
        return false;
    }

    /** 与待办列表口径一致：处理人、创建人、审批人（含历史）可访问工单本身。 */
    private boolean isWorkOrderParticipant(WorkOrder wo, Long userId) {
        if (userId == null) {
            return false;
        }
        if (isPlatformAdmin(userId)) {
            return true;
        }
        if (Objects.equals(wo.getAssigneeId(), userId) || Objects.equals(wo.getCreatedBy(), userId)) {
            return true;
        }
        if (canApprove(wo, userId) || wasApprover(wo.getId(), userId)) {
            return true;
        }
        return handlerLogRepository.findByWorkOrderIdOrderByCreatedAtAscIdAsc(wo.getId()).stream()
                .anyMatch(h -> Objects.equals(h.getActorId(), userId)
                        || Objects.equals(h.getToAssigneeId(), userId)
                        || Objects.equals(h.getFromAssigneeId(), userId));
    }

    private void assertActive(WorkOrder wo) {
        if (!"ACTIVE".equals(wo.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单已结束");
        }
    }

    private void assertNotSuspended(WorkOrder wo) {
        if (wo.isSuspended()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单已挂起，请先恢复");
        }
    }

    @Transactional
    public Map<String, Object> suspend(Long id, String remark, String resumePlan, LocalDate resumeDueOn, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，请先完成审批或驳回");
        }
        if (wo.isSuspended()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单已挂起");
        }
        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人或管理员可挂起");
        }
        String note = blankToNull(remark);
        if (note == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写挂起备注");
        }
        String plan = resumePlan == null ? "" : resumePlan.trim().toUpperCase(Locale.ROOT);
        if (!"DATE".equals(plan) && !"TBD".equals(plan)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择预计恢复日，或选择待定");
        }
        if ("DATE".equals(plan)) {
            if (resumeDueOn == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择预计恢复日");
            }
            if (resumeDueOn.isBefore(LocalDate.now(ZoneId.of("Asia/Shanghai")))) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "预计恢复日不能早于今天");
            }
        } else {
            resumeDueOn = null;
        }
        OffsetDateTime now = OffsetDateTime.now();
        wo.setSuspended(true);
        wo.setSuspendRemark(note);
        wo.setSuspendedAt(now);
        wo.setSuspendedBy(user.getId());
        wo.setResumePlan(plan);
        wo.setResumeDueOn(resumeDueOn);
        wo.setUpdatedAt(now);
        workOrderRepository.save(wo);
        markItemsOnHold(wo, true);
        String planText = "TBD".equals(plan) ? "预计恢复日待定" : "预计恢复日 " + resumeDueOn;
        recordHandler(wo.getId(), "SUSPEND", user, wo.getAssigneeId(), wo.getAssigneeId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(), note + "；" + planText, now);
        return toDetail(wo, user);
    }

    @Transactional
    public Map<String, Object> resume(Long id, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (!wo.isSuspended()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单未挂起");
        }
        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人或管理员可恢复");
        }
        LocalDate start = wo.getSuspendedAt() == null
                ? LocalDate.now(ZoneId.of("Asia/Shanghai"))
                : wo.getSuspendedAt().atZoneSameInstant(ZoneId.of("Asia/Shanghai")).toLocalDate();
        LocalDate today = LocalDate.now(ZoneId.of("Asia/Shanghai"));
        int days = (int) Math.max(0, java.time.temporal.ChronoUnit.DAYS.between(start, today));
        extendSlaForItems(wo, days);
        wo.setSuspendExtendedDays(wo.getSuspendExtendedDays() + days);
        wo.setSuspended(false);
        wo.setUpdatedAt(OffsetDateTime.now());
        workOrderRepository.save(wo);
        markItemsOnHold(wo, false);
        recordHandler(wo.getId(), "RESUME", user, wo.getAssigneeId(), wo.getAssigneeId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(),
                "恢复办理，因挂起顺延 " + days + " 天", OffsetDateTime.now());
        return toDetail(wo, user);
    }

    @Transactional
    public Map<String, Object> countersign(Long id, String remark, String toStage, List<Long> userIds, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.isSuspended()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工单已挂起，不能加签");
        }
        String note = blankToNull(remark);
        if (note == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "加签必须填写备注");
        }
        List<Long> added = normalizeCountersignUsers(userIds, user);
        OffsetDateTime now = OffsetDateTime.now();

        if (wo.getPendingApprovalId() != null) {
            WorkOrderApproval approval = approvalRepository.findById(wo.getPendingApprovalId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "审批单不存在"));
            if (!"PENDING".equals(approval.getStatus())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "审批已结束，不能加签");
            }
            if (!canActOnCountersign(wo, approval, user)) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人、尚未表态的审批人或管理员可加签");
            }
            List<Long> approvers = new ArrayList<>(
                    approval.getApproverUserIds() == null ? List.of() : approval.getApproverUserIds());
            List<Long> countersignIds = new ArrayList<>(
                    approval.getCountersignUserIds() == null ? List.of() : approval.getCountersignUserIds());
            for (Long uid : added) {
                if (approvers.contains(uid)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能加签已在审批名单中的人");
                }
                approvers.add(uid);
                countersignIds.add(uid);
            }
            approval.setApproverUserIds(approvers);
            approval.setCountersignUserIds(countersignIds);
            String merged = approval.getRemark() == null || approval.getRemark().isBlank()
                    ? "加签：" + note
                    : approval.getRemark() + "\n加签：" + note;
            approval.setRemark(merged);
            approvalRepository.save(approval);
            recordHandler(wo.getId(), "COUNTERSIGN", user, wo.getAssigneeId(), wo.getAssigneeId(),
                    approval.getFromStage(), approval.getToStage(),
                    "加签：" + namesOf(added) + "。" + note, now);
            notifyApprovalPendingTo(wo, approval, user, note, added);
            Map<String, Object> out = toDetail(wo, user);
            out.put("message", "已加签，须加签人全部同意后才会继续");
            return out;
        }

        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人或管理员可加签");
        }
        if (toStage == null || toStage.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择加签通过后要进入的阶段");
        }
        JsonNode transition = findTransition(wo, wo.getCurrentStageCode(), toStage.trim());
        if (transition == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "当前阶段不能流转到该目标");
        }
        assertRoleAllowed(user.getId(), transition.path("allowedRoleCodes"));
        if (transition.path("approvalRequired").asBoolean(false)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该流转已配置审批，请先提交流转，待审批生成后再加签");
        }
        String type = text(transition, "type");
        WorkOrderApproval approval = new WorkOrderApproval();
        approval.setWorkOrderId(wo.getId());
        approval.setFromStage(wo.getCurrentStageCode());
        approval.setToStage(toStage.trim());
        approval.setTransitionType(type == null || type.isBlank() ? "FORWARD" : type);
        approval.setStatus("PENDING");
        approval.setApprovalMode("ALL");
        approval.setRemark(note);
        approval.setApproverUserIds(new ArrayList<>(added));
        approval.setApprovedUserIds(new ArrayList<>());
        approval.setCountersignUserIds(new ArrayList<>(added));
        approval.setCreatedBy(user.getId());
        approval.setCreatedAt(now);
        approvalRepository.save(approval);
        wo.setPendingApprovalId(approval.getId());
        wo.setUpdatedAt(now);
        workOrderRepository.save(wo);
        recordHandler(wo.getId(), "COUNTERSIGN", user, wo.getAssigneeId(), wo.getAssigneeId(),
                approval.getFromStage(), approval.getToStage(),
                "临时加签：" + namesOf(added) + "。" + note, now);
        notifyApprovalPendingTo(wo, approval, user, note, added);
        Map<String, Object> out = toDetail(wo, user);
        out.put("message", "已发起临时加签，全部同意后进入下一步");
        return out;
    }

    private List<Long> normalizeCountersignUsers(List<Long> userIds, SysUser operator) {
        if (userIds == null || userIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择加签人");
        }
        LinkedHashSet<Long> ids = new LinkedHashSet<>();
        for (Long uid : userIds) {
            if (uid == null) {
                continue;
            }
            if (operator != null && uid.equals(operator.getId())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能加签自己");
            }
            if (sysUserRepository.findById(uid).isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "加签人不存在");
            }
            ids.add(uid);
        }
        if (ids.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择加签人");
        }
        return new ArrayList<>(ids);
    }

    private boolean canActOnCountersign(WorkOrder wo, WorkOrderApproval approval, SysUser user) {
        if (isAssigneeOrAdmin(wo, user.getId()) || isPlatformAdmin(user.getId())) {
            return true;
        }
        List<Long> approvers = approval.getApproverUserIds() == null ? List.of() : approval.getApproverUserIds();
        List<Long> approved = approval.getApprovedUserIds() == null ? List.of() : approval.getApprovedUserIds();
        return approvers.contains(user.getId()) && !approved.contains(user.getId());
    }

    private boolean canCountersign(WorkOrder wo, SysUser user) {
        if (!"ACTIVE".equals(wo.getStatus()) || wo.isSuspended()) {
            return false;
        }
        if (wo.getPendingApprovalId() == null) {
            return isAssigneeOrAdmin(wo, user.getId());
        }
        return approvalRepository.findById(wo.getPendingApprovalId())
                .filter(a -> "PENDING".equals(a.getStatus()))
                .map(a -> canActOnCountersign(wo, a, user))
                .orElse(false);
    }

    private String namesOf(List<Long> userIds) {
        return userIds.stream().map(this::displayName).collect(Collectors.joining("、"));
    }

    private void markItemsOnHold(WorkOrder wo, boolean onHold) {
        for (WorkOrderItem item : workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId())) {
            vulnerabilityRepository.findById(item.getVulnerabilityId()).ifPresent(vuln -> {
                if (onHold && vuln.getSlaDueAt() != null && vuln.getSlaDueOriginal() == null) {
                    vuln.setSlaDueOriginal(vuln.getSlaDueAt());
                }
                vuln.setSlaOnHold(onHold);
                vulnerabilityRepository.save(vuln);
            });
        }
    }

    private void extendSlaForItems(WorkOrder wo, int days) {
        if (days <= 0) {
            return;
        }
        for (WorkOrderItem item : workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId())) {
            vulnerabilityRepository.findById(item.getVulnerabilityId()).ifPresent(vuln -> {
                if (vuln.getSlaDueAt() == null) {
                    return;
                }
                if (vuln.getSlaDueOriginal() == null) {
                    vuln.setSlaDueOriginal(vuln.getSlaDueAt());
                }
                vuln.setSlaDueAt(vuln.getSlaDueAt().plusDays(days));
                vulnerabilityRepository.save(vuln);
            });
        }
    }

    private Page<WorkOrder> suspendedTodos(SysUser user, Pageable pr) {
        List<WorkOrder> matched = new ArrayList<>();
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        boolean admin = isPlatformAdmin(user.getId());
        for (WorkOrder wo : workOrderRepository.findByStatusAndSuspendedTrueOrderByUpdatedAtDesc("ACTIVE")) {
            if (!admin && (wo.getAssigneeId() == null || !wo.getAssigneeId().equals(user.getId()))) {
                continue;
            }
            if (overdueVisible(wo, scope)) {
                matched.add(wo);
            }
        }
        int start = (int) Math.min(pr.getOffset(), matched.size());
        int end = Math.min(start + pr.getPageSize(), matched.size());
        return new PageImpl<>(matched.subList(start, end), pr, matched.size());
    }

    private Map<String, Object> toSummary(WorkOrder wo, SysUser user) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", wo.getId());
        m.put("ticketNo", wo.getTicketNo());
        m.put("title", wo.getTitle());
        m.put("vulnerabilityId", wo.getVulnerabilityId());
        m.put("remediationReportId", wo.getRemediationReportId());
        String stageCode = effectiveStageCode(wo);
        m.put("currentStageCode", stageCode);
        m.put("dispositionStatus", wo.getDispositionStatus());
        m.put("assigneeId", wo.getAssigneeId());
        m.put("assigneeName", displayName(wo.getAssigneeId()));
        m.put("status", wo.getStatus());
        m.put("launchType", wo.getLaunchType());
        m.put("pendingApprovalId", wo.getPendingApprovalId());
        m.put("createdBy", wo.getCreatedBy());
        m.put("createdAt", wo.getCreatedAt());
        m.put("updatedAt", wo.getUpdatedAt());
        m.put("todoType", todoType(wo, user));
        List<WorkOrderItem> items = workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId());
        m.put("itemCount", items.isEmpty() ? 1 : items.size());
        if (wo.getPendingApprovalId() != null) {
            Map<String, Object> preview = itemOutcomePreviewFrom(items);
            m.put("itemChangePreview", preview);
            if (Boolean.TRUE.equals(preview.get("willSplit"))) {
                m.put("pendingSplitHint", preview.get("summary"));
            }
        }
        JsonNode stage = findStage(wo, stageCode);
        m.put("currentStageName", stage == null ? stageCode : text(stage, "name"));
        m.put("suspended", wo.isSuspended());
        m.put("suspendRemark", wo.getSuspendRemark());
        m.put("suspendedAt", wo.getSuspendedAt());
        m.put("resumePlan", wo.getResumePlan());
        m.put("resumeDueOn", wo.getResumeDueOn());
        m.put("suspendExtendedDays", wo.getSuspendExtendedDays());
        return m;
    }

    private Map<String, Object> toDetail(WorkOrder wo, SysUser user) {
        Map<String, Object> m = toSummary(wo, user);
        m.put("workflowId", wo.getWorkflowId());
        m.put("workflowVersionId", wo.getWorkflowVersionId());
        if (wo.getWorkflowId() != null) {
            workflowRepository.findById(wo.getWorkflowId()).ifPresent(wf -> m.put("workflowName", wf.getName()));
        }
        if (wo.getWorkflowVersionId() != null) {
            workflowVersionRepository.findById(wo.getWorkflowVersionId())
                    .ifPresent(v -> m.put("workflowVersionNo", v.getVersionNo()));
        }
        m.put("flowStages", buildFlowStages(wo));
        m.put("nextActions", buildNextActions(wo));
        m.put("createdByName", displayName(wo.getCreatedBy()));
        m.put("closedAt", wo.getClosedAt());
        m.put("availableTransitions", wo.isSuspended() ? List.of() : availableTransitions(wo, user));
        m.put("canReassign", "ACTIVE".equals(wo.getStatus())
                && !wo.isSuspended()
                && wo.getPendingApprovalId() == null
                && isAssigneeOrAdmin(wo, user.getId())
                && Optional.ofNullable(findStage(wo, wo.getCurrentStageCode()))
                .map(s -> s.path("allowReassign").asBoolean(true)).orElse(true));
        m.put("canSuspend", "ACTIVE".equals(wo.getStatus())
                && !wo.isSuspended()
                && wo.getPendingApprovalId() == null
                && isAssigneeOrAdmin(wo, user.getId()));
        m.put("canResume", "ACTIVE".equals(wo.getStatus())
                && wo.isSuspended()
                && isAssigneeOrAdmin(wo, user.getId()));
        m.put("canApprove", canApprove(wo, user.getId()));
        m.put("canCountersign", canCountersign(wo, user));
        m.put("canEditItems", "ACTIVE".equals(wo.getStatus())
                && wo.getPendingApprovalId() == null
                && isAssigneeOrAdmin(wo, user.getId()));
        m.put("splitFromWorkOrderId", wo.getSplitFromWorkOrderId());
        if (wo.getSplitFromWorkOrderId() != null) {
            workOrderRepository.findById(wo.getSplitFromWorkOrderId())
                    .ifPresent(p -> m.put("splitFromTicketNo", p.getTicketNo()));
        }

        if (wo.getPendingApprovalId() != null) {
            approvalRepository.findById(wo.getPendingApprovalId()).ifPresent(a -> {
                Map<String, Object> ap = new LinkedHashMap<>();
                ap.put("id", a.getId());
                ap.put("fromStage", a.getFromStage());
                ap.put("toStage", a.getToStage());
                ap.put("status", a.getStatus());
                ap.put("approvalMode", a.getApprovalMode());
                ap.put("remark", a.getRemark());
                ap.put("approverUserIds", a.getApproverUserIds());
                ap.put("approvedUserIds", a.getApprovedUserIds());
                ap.put("approverNames", (a.getApproverUserIds() == null ? List.<Long>of() : a.getApproverUserIds())
                        .stream().map(this::displayName).toList());
                List<Long> countersignIds = a.getCountersignUserIds() == null ? List.of() : a.getCountersignUserIds();
                ap.put("countersignUserIds", countersignIds);
                ap.put("countersignNames", countersignIds.stream().map(this::displayName).toList());
                Object preview = m.get("itemChangePreview");
                if (preview instanceof Map<?, ?> previewMap) {
                    ap.put("itemChange", previewMap);
                    ap.put("changeSummary", previewMap.get("summary"));
                }
                m.put("pendingApproval", ap);
            });
        }

        List<Map<String, Object>> approvals = new ArrayList<>();
        for (WorkOrderApproval a : approvalRepository.findByWorkOrderIdOrderByCreatedAtDesc(wo.getId())) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", a.getId());
            row.put("fromStage", a.getFromStage());
            row.put("toStage", a.getToStage());
            row.put("status", a.getStatus());
            row.put("remark", a.getRemark());
            row.put("decisionRemark", a.getDecisionRemark());
            row.put("createdAt", a.getCreatedAt());
            row.put("decidedAt", a.getDecidedAt());
            row.put("decidedByName", displayName(a.getDecidedBy()));
            approvals.add(row);
        }
        m.put("approvals", approvals);

        List<Map<String, Object>> itemRows = new ArrayList<>();
        List<WorkOrderItem> items = workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId());
        if (items.isEmpty()) {
            vulnerabilityRepository.findById(wo.getVulnerabilityId()).ifPresent(v -> itemRows.add(vulnItemRow(v, true)));
        } else {
            for (WorkOrderItem item : items) {
                vulnerabilityRepository.findById(item.getVulnerabilityId()).ifPresent(v ->
                        itemRows.add(vulnItemRow(v, item)));
            }
        }
        m.put("items", itemRows);
        m.put("itemCount", itemRows.size());

        vulnerabilityRepository.findById(wo.getVulnerabilityId()).ifPresent(v -> {
            m.put("vulnTitle", v.getTitle());
            m.put("severityLevel", v.getSeverityLevel());
            m.put("appSubsystemId", v.getAppSubsystemId());
        });

        List<WorkOrderHandlerLog> logs = handlerLogRepository.findByWorkOrderIdOrderByCreatedAtAscIdAsc(wo.getId());
        List<Map<String, Object>> logRows = new ArrayList<>();
        LinkedHashMap<Long, Map<String, Object>> processHandlers = new LinkedHashMap<>();
        for (WorkOrderHandlerLog h : logs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", h.getId());
            row.put("eventType", h.getEventType());
            row.put("eventTypeLabel", handlerEventLabel(h.getEventType()));
            row.put("actorId", h.getActorId());
            row.put("actorName", displayName(h.getActorId()));
            row.put("fromAssigneeId", h.getFromAssigneeId());
            row.put("fromAssigneeName", displayName(h.getFromAssigneeId()));
            row.put("toAssigneeId", h.getToAssigneeId());
            row.put("toAssigneeName", displayName(h.getToAssigneeId()));
            row.put("fromStage", h.getFromStage());
            row.put("toStage", h.getToStage());
            row.put("remark", h.getRemark());
            row.put("createdAt", h.getCreatedAt());
            logRows.add(row);
            rememberHandler(processHandlers, h.getActorId());
            rememberHandler(processHandlers, h.getFromAssigneeId());
            rememberHandler(processHandlers, h.getToAssigneeId());
        }
        m.put("handlerLogs", logRows);
        m.put("processHandlers", new ArrayList<>(processHandlers.values()));
        m.put("currentHandlerId", wo.getAssigneeId());
        m.put("currentHandlerName", displayName(wo.getAssigneeId()));
        boolean allowAttach = wo.getWorkflowId() == null || workflowRepository.findById(wo.getWorkflowId())
                .map(wf -> Boolean.TRUE.equals(wf.getAllowTransitionAttachment()))
                .orElse(true);
        m.put("allowTransitionAttachment", allowAttach);
        m.put("canUploadAttachment", allowAttach && "ACTIVE".equals(wo.getStatus())
                && wo.getPendingApprovalId() == null
                && isAssigneeOrAdmin(wo, user.getId()));
        List<Map<String, Object>> attachRows = new ArrayList<>();
        for (WorkOrderAttachment a : attachmentRepository.findByWorkOrderIdOrderByIdAsc(wo.getId())) {
            attachRows.add(toAttachmentView(wo, a));
        }
        m.put("attachments", attachRows);
        return m;
    }

    private Map<String, Object> toAttachmentView(WorkOrder wo, WorkOrderAttachment a) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", a.getId());
        row.put("fileName", a.getFileName());
        row.put("fileSize", a.getFileSize());
        row.put("contentType", a.getContentType());
        row.put("stageCode", a.getStageCode());
        JsonNode stage = a.getStageCode() == null ? null : findStage(wo, a.getStageCode());
        row.put("stageName", stage == null ? a.getStageCode() : text(stage, "name"));
        row.put("uploadedBy", a.getUploadedBy());
        row.put("uploadedByName", displayName(a.getUploadedBy()));
        row.put("uploadedAt", a.getUploadedAt());
        return row;
    }

    private List<Map<String, Object>> buildFlowStages(WorkOrder wo) {
        JsonNode snap = loadSnapshot(wo);
        List<Map<String, Object>> stages = new ArrayList<>();
        if (snap == null || !snap.path("stages").isArray()) {
            return stages;
        }
        List<JsonNode> nodes = new ArrayList<>();
        snap.path("stages").forEach(nodes::add);
        nodes.sort(Comparator.comparingInt(n -> n.path("sortOrder").asInt(0)));
        String current = effectiveStageCode(wo);
        for (JsonNode n : nodes) {
            String code = text(n, "code");
            if (code == null || code.isBlank()) {
                continue;
            }
            String type = text(n, "type");
            if ("ABNORMAL_TERMINAL".equals(type) && !code.equals(current)) {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("code", code);
            row.put("name", n.path("name").asText(code));
            row.put("type", type);
            stages.add(row);
        }
        int currentIdx = -1;
        for (int i = 0; i < stages.size(); i++) {
            if (current != null && current.equals(stages.get(i).get("code"))) {
                currentIdx = i;
                break;
            }
        }
        for (int i = 0; i < stages.size(); i++) {
            stages.get(i).put("reached", currentIdx >= 0 && i <= currentIdx);
            stages.get(i).put("current", i == currentIdx);
        }
        return stages;
    }

    private List<Map<String, Object>> buildNextActions(WorkOrder wo) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!"ACTIVE".equals(wo.getStatus())) {
            return out;
        }
        String currentHandler = displayName(wo.getAssigneeId());
        if (wo.getPendingApprovalId() != null) {
            approvalRepository.findById(wo.getPendingApprovalId()).ifPresent(a -> {
                JsonNode toStage = findStage(wo, a.getToStage());
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("to", a.getToStage());
                row.put("toName", toStage == null ? a.getToStage() : text(toStage, "name"));
                row.put("type", a.getTransitionType());
                row.put("approvalRequired", true);
                row.put("pending", true);
                row.put("trigger", "MANUAL");
                row.put("triggerLabel", "待审批");
                List<String> names = (a.getApproverUserIds() == null ? List.<Long>of() : a.getApproverUserIds())
                        .stream().map(this::displayName).filter(Objects::nonNull).toList();
                row.put("handlerNames", names);
                row.put("allowedRoleNames", List.of());
                String who = names.isEmpty()
                        ? "待审批人处理"
                        : "待 " + String.join("、", names) + " 审批";
                Map<String, Object> preview = itemOutcomePreview(wo);
                String change = textValue(preview.get("summary"));
                row.put("handlerText", change == null || change.isBlank() ? who : who + " · " + change);
                row.put("itemChange", preview);
                out.add(row);
            });
            return out;
        }
        JsonNode snap = loadSnapshot(wo);
        if (snap == null || !snap.path("transitions").isArray()) {
            return out;
        }
        Map<String, String> roleNames = roleRepository.findAll().stream()
                .collect(Collectors.toMap(Role::getCode, Role::getName, (a, b) -> a));
        for (JsonNode t : snap.path("transitions")) {
            if (!wo.getCurrentStageCode().equals(text(t, "from"))) {
                continue;
            }
            String to = text(t, "to");
            JsonNode toStage = findStage(wo, to);
            boolean appr = t.path("approvalRequired").asBoolean(false);
            String trigger = text(t, "trigger");
            List<String> allowedRoleNames = new ArrayList<>();
            JsonNode allowed = t.path("allowedRoleCodes");
            if (allowed.isArray()) {
                for (JsonNode r : allowed) {
                    String code = r.asText(null);
                    if (code == null || code.isBlank()) {
                        continue;
                    }
                    allowedRoleNames.add(roleNames.getOrDefault(code, code));
                }
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("to", to);
            row.put("toName", toStage == null ? to : text(toStage, "name"));
            row.put("type", text(t, "type"));
            row.put("approvalRequired", appr);
            row.put("pending", false);
            row.put("trigger", trigger);
            row.put("triggerLabel", triggerLabel(trigger));
            row.put("attachmentRequired", text(t, "attachmentRequired"));
            row.put("allowedRoleNames", allowedRoleNames);
            if (appr) {
                List<String> names = resolveApprovers(t).stream()
                        .map(this::displayName).filter(Objects::nonNull).toList();
                row.put("handlerNames", names);
                row.put("handlerText", names.isEmpty()
                        ? "需审批（未配置审批人）"
                        : "需审批：" + String.join("、", names));
            } else {
                String who = currentHandler != null ? currentHandler : "未指定";
                row.put("handlerNames", currentHandler == null ? List.of() : List.of(currentHandler));
                if (!allowedRoleNames.isEmpty()) {
                    row.put("handlerText", "办理人 " + who + "（可由 " + String.join("、", allowedRoleNames) + " 推进）");
                } else {
                    row.put("handlerText", "办理人 " + who);
                }
            }
            out.add(row);
        }
        return out;
    }

    private static String triggerLabel(String trigger) {
        if (trigger == null || trigger.isBlank()) {
            return "手动";
        }
        return switch (trigger.toUpperCase(Locale.ROOT)) {
            case "MANUAL" -> "手动";
            case "RESCAN_PASS" -> "复测通过";
            case "RESCAN_FAIL" -> "复测未通过";
            default -> trigger;
        };
    }

    private void assertAttachmentReady(WorkOrder wo, JsonNode transition) {
        if (!"REQUIRED".equalsIgnoreCase(text(transition, "attachmentRequired"))) {
            return;
        }
        if (wo.getWorkflowId() != null) {
            boolean allowed = workflowRepository.findById(wo.getWorkflowId())
                    .map(wf -> Boolean.TRUE.equals(wf.getAllowTransitionAttachment()))
                    .orElse(true);
            if (!allowed) {
                return;
            }
        }
        long n = attachmentRepository.countByWorkOrderIdAndStageCode(wo.getId(), wo.getCurrentStageCode());
        if (n <= 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该流转须上传附件");
        }
    }

    @Transactional
    public Map<String, Object> uploadAttachment(Long id, MultipartFile file, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，暂不可上传附件");
        }
        if (!isAssigneeOrAdmin(wo, user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅当前处理人或管理员可上传附件");
        }
        if (wo.getWorkflowId() != null) {
            boolean allowed = workflowRepository.findById(wo.getWorkflowId())
                    .map(wf -> Boolean.TRUE.equals(wf.getAllowTransitionAttachment()))
                    .orElse(true);
            if (!allowed) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该流程不允许流转附件");
            }
        }
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择文件");
        }
        if (file.getSize() > MAX_ATTACH_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单个附件不超过 20MB");
        }
        String original = file.getOriginalFilename() == null ? "file" : Path.of(file.getOriginalFilename()).getFileName().toString();
        String ext = "";
        int dot = original.lastIndexOf('.');
        if (dot >= 0 && dot < original.length() - 1) {
            ext = original.substring(dot + 1).toLowerCase(Locale.ROOT);
        }
        if (ext.isBlank() || !ATTACH_EXT.contains(ext)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的附件类型");
        }
        String stored = UUID.randomUUID().toString().replace("-", "") + "." + ext;
        try {
            storedFiles.putNew(attachKey(wo.getId(), stored), file.getBytes(), "对象存储不通，附件没有传上。");
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "保存附件失败");
        }
        OffsetDateTime now = OffsetDateTime.now();
        WorkOrderAttachment a = new WorkOrderAttachment();
        a.setWorkOrderId(wo.getId());
        a.setStageCode(wo.getCurrentStageCode());
        a.setFileName(original);
        a.setFileSize(file.getSize());
        a.setContentType(file.getContentType());
        a.setStorageKey(stored);
        a.setUploadedBy(user.getId());
        a.setUploadedAt(now);
        attachmentRepository.save(a);
        recordHandler(wo.getId(), "ATTACH", user, wo.getAssigneeId(), wo.getAssigneeId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(), "上传 " + original, now);
        return toAttachmentView(wo, a);
    }

    @Transactional(readOnly = true)
    public byte[] readAttachment(Long id, Long attachmentId, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        WorkOrderAttachment a = attachmentRepository.findById(attachmentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "附件不存在"));
        if (!wo.getId().equals(a.getWorkOrderId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "附件不存在");
        }
        return storedFiles.read(attachKey(wo.getId(), a.getStorageKey()), "附件文件缺失");
    }

    public String attachmentDownloadName(Long attachmentId) {
        return attachmentRepository.findById(attachmentId).map(WorkOrderAttachment::getFileName).orElse("attachment");
    }

    public String attachmentContentType(Long attachmentId) {
        return attachmentRepository.findById(attachmentId)
                .map(WorkOrderAttachment::getContentType)
                .filter(s -> s != null && !s.isBlank())
                .orElse("application/octet-stream");
    }

    @Transactional
    public void deleteAttachment(Long id, Long attachmentId, SysUser user) {
        WorkOrder wo = requireVisible(id, user);
        assertActive(wo);
        if (wo.getPendingApprovalId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "存在待审批流转，暂不可删除附件");
        }
        WorkOrderAttachment a = attachmentRepository.findById(attachmentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "附件不存在"));
        if (!wo.getId().equals(a.getWorkOrderId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "附件不存在");
        }
        if (!isAssigneeOrAdmin(wo, user.getId()) && !Objects.equals(a.getUploadedBy(), user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "无权删除该附件");
        }
        storedFiles.delete(attachKey(wo.getId(), a.getStorageKey()));
        attachmentRepository.delete(a);
        recordHandler(wo.getId(), "ATTACH_DELETE", user, wo.getAssigneeId(), wo.getAssigneeId(),
                wo.getCurrentStageCode(), wo.getCurrentStageCode(),
                "删除 " + a.getFileName(), OffsetDateTime.now());
    }

    private static String attachKey(Long workOrderId, String storageKey) {
        return "work-order-attachments/" + workOrderId + "/" + storageKey;
    }

    private void rememberHandler(LinkedHashMap<Long, Map<String, Object>> map, Long userId) {
        if (userId == null || map.containsKey(userId)) {
            return;
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("userId", userId);
        row.put("displayName", displayName(userId));
        map.put(userId, row);
    }

    private static String handlerEventLabel(String type) {
        if (type == null) return "-";
        return switch (type) {
            case "CREATE" -> "创建";
            case "ASSIGN" -> "指定处理人";
            case "REASSIGN" -> "转派";
            case "TRANSITION" -> "流转";
            case "ATTACH" -> "上传附件";
            case "ATTACH_DELETE" -> "删除附件";
            case "APPROVAL_PASS" -> "审批通过";
            case "APPROVAL_REJECT" -> "审批驳回";
            case "COUNTERSIGN" -> "加签";
            case "SUSPEND" -> "挂起";
            case "RESUME" -> "恢复";
            case "SPLIT_OUT" -> "拆出后续工单";
            case "SPLIT_IN" -> "由原单拆入";
            case "ITEM_CLOSE" -> "子项关闭";
            case "AUTO_ASSIGN" -> "自动指定处理人";
            default -> type;
        };
    }

    private int countItems(WorkOrder wo) {
        List<WorkOrderItem> items = workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId());
        return items.isEmpty() ? 1 : items.size();
    }

    private Map<String, Object> itemOutcomePreview(WorkOrder wo) {
        return itemOutcomePreviewFrom(workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId()));
    }

    private Map<String, Object> itemOutcomePreviewFrom(List<WorkOrderItem> items) {
        List<WorkOrderItem> active = items == null ? List.of() : items.stream()
                .filter(WorkOrderItem::isActive)
                .toList();
        int follow = 0;
        int defer = 0;
        int closeNow = 0;
        if (active.isEmpty() && (items == null || items.isEmpty())) {
            follow = 1;
        } else {
            for (WorkOrderItem it : active) {
                String o = lenientOutcome(it.getOutcome());
                if ("DEFER".equals(o)) {
                    defer++;
                } else if ("FOLLOW".equals(o)) {
                    follow++;
                } else {
                    closeNow++;
                }
            }
        }
        int current = follow + defer + closeNow;
        int after = follow;
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("currentCount", current);
        p.put("follow", follow);
        p.put("defer", defer);
        p.put("closeNow", closeNow);
        p.put("afterCount", after);
        p.put("willSplit", defer > 0);
        p.put("countChanged", defer > 0 || closeNow > 0);
        p.put("summary", itemChangeSummary(current, follow, defer, closeNow));
        return p;
    }

    private static String itemChangeSummary(int current, int follow, int defer, int closeNow) {
        if (defer == 0 && closeNow == 0) {
            return "通过后本单 " + current + " 条全部进入下一阶段，漏洞数不变。";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("当前 ").append(current).append(" 条。通过后：本单保留 ")
                .append(follow).append(" 条进入下一阶段");
        if (closeNow > 0) {
            sb.append("；").append(closeNow).append(" 条本单关闭");
        }
        if (defer > 0) {
            sb.append("；").append(defer).append(" 条未完成将拆成新工单继续修复");
        }
        sb.append("。");
        return sb.toString();
    }

    private static String textValue(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    private Map<String, Object> vulnItemRow(Vulnerability v, boolean active) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("vulnerabilityId", v.getId());
        row.put("title", v.getTitle());
        row.put("severityLevel", v.getSeverityLevel());
        row.put("dispositionStatus", v.getDispositionStatus());
        row.put("vendorVulnId", v.getVendorVulnId());
        row.put("active", active);
        row.put("slaDueAt", v.getSlaDueAt());
        row.put("slaDueOriginal", v.getSlaDueOriginal());
        row.put("slaOnHold", v.isSlaOnHold());
        return row;
    }

    private Map<String, Object> vulnItemRow(Vulnerability v, WorkOrderItem item) {
        Map<String, Object> row = vulnItemRow(v, item.isActive());
        row.put("id", item.getId());
        row.put("outcome", lenientOutcome(item.getOutcome()));
        row.put("splitToWorkOrderId", item.getSplitToWorkOrderId());
        if (item.getSplitToWorkOrderId() != null) {
            workOrderRepository.findById(item.getSplitToWorkOrderId())
                    .ifPresent(w -> row.put("splitToTicketNo", w.getTicketNo()));
        }
        return row;
    }

    private boolean canApprove(WorkOrder wo, Long userId) {
        if (wo.getPendingApprovalId() == null) {
            return false;
        }
        return approvalRepository.findById(wo.getPendingApprovalId())
                .filter(a -> "PENDING".equals(a.getStatus()))
                .map(a -> {
                    List<Long> ids = a.getApproverUserIds() == null ? List.of() : a.getApproverUserIds();
                    return ids.contains(userId) || isPlatformAdmin(userId);
                }).orElse(false);
    }

    private String todoType(WorkOrder wo, SysUser user) {
        if (wo.getPendingApprovalId() != null && canApprove(wo, user.getId())) {
            return "APPROVAL";
        }
        if (Objects.equals(wo.getAssigneeId(), user.getId()) && "ACTIVE".equals(wo.getStatus())) {
            return "ASSIGNEE";
        }
        if (wasApprover(wo.getId(), user.getId())) {
            return "APPROVED";
        }
        if (Objects.equals(wo.getAssigneeId(), user.getId())) {
            return "ASSIGNEE";
        }
        if (Objects.equals(wo.getCreatedBy(), user.getId())) {
            return "CREATED";
        }
        return "OTHER";
    }

    private boolean wasApprover(Long workOrderId, Long userId) {
        for (WorkOrderApproval a : approvalRepository.findByWorkOrderIdOrderByCreatedAtDesc(workOrderId)) {
            if (Objects.equals(a.getDecidedBy(), userId)) {
                return true;
            }
            if (a.getApproverUserIds() != null && a.getApproverUserIds().contains(userId)) {
                return true;
            }
            if (a.getApprovedUserIds() != null && a.getApprovedUserIds().contains(userId)) {
                return true;
            }
        }
        return false;
    }

    private String displayName(Long userId) {
        if (userId == null) {
            return null;
        }
        return sysUserRepository.findById(userId)
                .map(UserLabels::format)
                .orElse("#" + userId);
    }

    private void notifyWorkOrder(String eventCode, Long recipientId, SysUser actor, WorkOrder wo,
                                 Map<String, String> extra) {
        if (recipientId == null) {
            return;
        }
        inAppNotificationService.notifyEvent(
                eventCode, recipientId, actor == null ? null : actor.getId(), wo.getId(),
                notifyVars(wo, actor, extra));
    }

    private void notifyApprovalPending(WorkOrder wo, WorkOrderApproval approval, SysUser actor, String remark) {
        List<Long> approvers = approval.getApproverUserIds() == null ? List.of() : approval.getApproverUserIds();
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("fromStageName", stageDisplay(wo, approval.getFromStage()));
        extra.put("toStageName", stageDisplay(wo, approval.getToStage()));
        extra.put("submitterName", Optional.ofNullable(UserLabels.format(actor)).orElse(""));
        extra.put("remark", remark == null ? "" : remark);
        extra.put("remarkLine", remarkLine(remark));
        inAppNotificationService.notifyEvent(
                "APPROVAL_PENDING", approvers, actor == null ? null : actor.getId(), wo.getId(),
                notifyVars(wo, actor, extra));
    }

    private void notifyApprovalPendingTo(WorkOrder wo, WorkOrderApproval approval, SysUser actor,
                                         String remark, List<Long> recipients) {
        if (recipients == null || recipients.isEmpty()) {
            return;
        }
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("fromStageName", stageDisplay(wo, approval.getFromStage()));
        extra.put("toStageName", stageDisplay(wo, approval.getToStage()));
        extra.put("submitterName", Optional.ofNullable(UserLabels.format(actor)).orElse(""));
        extra.put("remark", remark == null ? "" : remark);
        extra.put("remarkLine", remarkLine(remark));
        inAppNotificationService.notifyEvent(
                "APPROVAL_PENDING", recipients, actor == null ? null : actor.getId(), wo.getId(),
                notifyVars(wo, actor, extra));
    }

    private void notifyApprovalResult(WorkOrder wo, WorkOrderApproval approval, SysUser actor,
                                      boolean passed, String remark) {
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("fromStageName", stageDisplay(wo, approval.getFromStage()));
        extra.put("toStageName", stageDisplay(wo, approval.getToStage()));
        extra.put("submitterName", nullToEmpty(displayName(approval.getCreatedBy())));
        extra.put("remark", remark == null ? "" : remark);
        extra.put("remarkLine", remarkLine(remark));
        inAppNotificationService.notifyEvent(
                passed ? "APPROVAL_PASSED" : "APPROVAL_REJECTED",
                approval.getCreatedBy(),
                actor == null ? null : actor.getId(),
                wo.getId(),
                notifyVars(wo, actor, extra));
    }

    private Map<String, String> notifyVars(WorkOrder wo, SysUser actor, Map<String, String> extra) {
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("ticketNo", nullToEmpty(wo.getTicketNo()));
        vars.put("title", nullToEmpty(wo.getTitle()));
        vars.put("stageName", stageDisplay(wo, wo.getCurrentStageCode()));
        vars.put("itemCount", String.valueOf(
                workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId()).size()));
        vars.put("actorName", actor == null ? "" : nullToEmpty(UserLabels.format(actor)));
        vars.put("workOrderId", wo.getId() == null ? "" : String.valueOf(wo.getId()));
        if (extra != null) {
            extra.forEach((k, v) -> vars.put(k, v == null ? "" : v));
        }
        vars.putIfAbsent("remark", "");
        vars.putIfAbsent("remarkLine", remarkLine(vars.get("remark")));
        vars.putIfAbsent("newAssigneeName", "");
        vars.putIfAbsent("submitterName", vars.get("actorName"));
        vars.putIfAbsent("fromStageName", vars.get("stageName"));
        vars.putIfAbsent("toStageName", vars.get("stageName"));
        return vars;
    }

    private String stageDisplay(WorkOrder wo, String code) {
        if (code == null || code.isBlank()) {
            return "";
        }
        JsonNode stage = findStage(wo, code);
        String name = stage == null ? null : text(stage, "name");
        return name == null || name.isBlank() ? code : name;
    }

    private static String remarkLine(String remark) {
        if (remark == null || remark.isBlank()) {
            return "";
        }
        return "备注：" + remark.trim() + "。";
    }

    private static String nullToEmpty(String v) {
        return v == null ? "" : v;
    }

    /** 发起后工单进入的阶段：流程里标记为初始阶段的那一档，不再写死修复中。 */
    public StageRef initialStage(Long workflowVersionId) {
        StageRef found = readStage(workflowVersionId, "INITIAL");
        return found != null ? found : new StageRef("PENDING", "待确认", "INITIAL");
    }

    /** 列表把漏洞改成处置中时，工单落到流程里的处置中阶段。 */
    public StageRef progressStage(Long workflowVersionId) {
        StageRef found = readStage(workflowVersionId, "IN_PROGRESS");
        return found != null ? found : new StageRef("FIXING", "修复中", "IN_PROGRESS");
    }

    public record StageRef(String code, String name, String type) {
    }

    private StageRef readStage(Long workflowVersionId, String stageType) {
        if (workflowVersionId == null) {
            return null;
        }
        WorkflowVersion ver = workflowVersionRepository.findById(workflowVersionId).orElse(null);
        if (ver == null || ver.getSnapshotJson() == null || ver.getSnapshotJson().isBlank()) {
            return null;
        }
        try {
            JsonNode stages = objectMapper.readTree(ver.getSnapshotJson()).path("stages");
            if (!stages.isArray()) {
                return null;
            }
            for (JsonNode stage : stages) {
                if (stageType.equalsIgnoreCase(stage.path("type").asText(""))) {
                    String code = stage.path("code").asText(null);
                    if (code == null || code.isBlank()) {
                        continue;
                    }
                    String name = stage.path("name").asText(code);
                    return new StageRef(code, name, stageType);
                }
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    public static String dispositionFor(String stageCode, String stageType) {
        return dispositionFromStage(stageCode, stageType);
    }

    private static String dispositionFromStage(String stageCode, String stageType) {
        return switch (stageCode) {
            case "PENDING" -> "PENDING";
            case "FIXING" -> "IN_PROGRESS";
            case "VERIFIED" -> "FIXED";
            case "CLOSED", "FALSE_POSITIVE" -> "CLOSED";
            default -> {
                if ("INITIAL".equals(stageType)) {
                    yield "PENDING";
                }
                if ("TERMINAL".equals(stageType) || "ABNORMAL_TERMINAL".equals(stageType)) {
                    yield "CLOSED";
                }
                yield "IN_PROGRESS";
            }
        };
    }

    private static String nextTicketNo(OffsetDateTime now) {
        String day = LocalDate.ofInstant(now.toInstant(), ZONE).format(DateTimeFormatter.BASIC_ISO_DATE);
        int n = ThreadLocalRandom.current().nextInt(100000, 999999);
        return "WO-" + day + "-" + n;
    }

    private static String text(JsonNode n, String field) {
        if (n == null) {
            return null;
        }
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static String blankToNull(String v) {
        if (v == null) {
            return null;
        }
        String t = v.trim();
        return t.isEmpty() ? null : t;
    }
}
