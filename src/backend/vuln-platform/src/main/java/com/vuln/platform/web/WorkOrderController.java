package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.RemediationReportService;
import com.vuln.platform.service.WorkOrderService;
import com.vuln.platform.web.dto.RemReportLaunchRequest;
import com.vuln.platform.web.dto.WorkOrderApprovalDecisionRequest;
import com.vuln.platform.web.dto.WorkOrderItemOutcomesRequest;
import com.vuln.platform.web.dto.WorkOrderReassignRequest;
import com.vuln.platform.web.dto.WorkOrderTransitionRequest;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class WorkOrderController {

    private final WorkOrderService workOrderService;
    private final RemediationReportService remediationReportService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;

    @PostMapping("/work-orders/batch-launch/preview")
    public Map<String, Object> batchLaunchPreview(@RequestBody RemReportLaunchRequest body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return remediationReportService.preview(body, user);
    }

    @PostMapping("/work-orders/batch-launch")
    public Map<String, Object> batchLaunch(@RequestBody RemReportLaunchRequest body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = remediationReportService.launch(body, user);
        opLogService.info(OpLogService.CAT_VULN, "LAUNCH_BATCH_WO", "批量发起处置工单",
                "ticketNo=" + result.get("ticketNo")
                        + ", success=" + result.get("successCount")
                        + ", skipped=" + result.get("skippedCount"),
                user, request);
        return result;
    }

    @GetMapping("/work-orders/todos")
    public Page<Map<String, Object>> todos(
            @RequestParam(defaultValue = "TODO") String view,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return workOrderService.listTodos(view, page, size, user);
    }

    @GetMapping("/work-orders/{id}")
    public Map<String, Object> detail(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return workOrderService.detail(id, user);
    }

    @GetMapping("/work-orders/{id}/remediation-checklist.xlsx")
    public ResponseEntity<byte[]> remediationChecklist(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        byte[] bytes = workOrderService.downloadChecklist(id, user);
        String filename = workOrderService.checklistDownloadFilename(id);
        String encoded = URLEncoder.encode(filename, StandardCharsets.UTF_8).replace("+", "%20");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + encoded)
                .contentType(MediaType.parseMediaType(
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(bytes);
    }

    @PostMapping(value = "/work-orders/{id}/attachments", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> uploadAttachment(
            @PathVariable Long id,
            @RequestParam("file") org.springframework.web.multipart.MultipartFile file,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = workOrderService.uploadAttachment(id, file, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_ATTACH", "工单上传附件",
                "woId=" + id + ", file=" + saved.get("fileName"), user, request);
        return saved;
    }

    @GetMapping("/work-orders/{id}/attachments/{attachmentId}")
    public ResponseEntity<byte[]> downloadAttachment(
            @PathVariable Long id,
            @PathVariable Long attachmentId,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        byte[] bytes = workOrderService.readAttachment(id, attachmentId, user);
        String filename = workOrderService.attachmentDownloadName(attachmentId);
        String encoded = URLEncoder.encode(filename, StandardCharsets.UTF_8).replace("+", "%20");
        String ctype = workOrderService.attachmentContentType(attachmentId);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + encoded)
                .contentType(MediaType.parseMediaType(ctype.contains("/") ? ctype : "application/octet-stream"))
                .body(bytes);
    }

    @DeleteMapping("/work-orders/{id}/attachments/{attachmentId}")
    public Map<String, Object> deleteAttachment(
            @PathVariable Long id,
            @PathVariable Long attachmentId,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        workOrderService.deleteAttachment(id, attachmentId, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_ATTACH_DEL", "工单删除附件",
                "woId=" + id + ", attId=" + attachmentId, user, request);
        return Map.of("ok", true);
    }

    /** @deprecated 兼容旧链接，等同整改清单下载 */
    @GetMapping("/work-orders/{id}/vuln-report.xlsx")
    public ResponseEntity<byte[]> vulnReportCompat(@PathVariable Long id, HttpServletRequest request) {
        return remediationChecklist(id, request);
    }

    @GetMapping("/vulnerabilities/{vulnId}/work-order")
    public Map<String, Object> byVuln(@PathVariable Long vulnId, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return workOrderService.detailByVuln(vulnId, user);
    }

    @PostMapping("/work-orders/{id}/transition")
    public Map<String, Object> transition(
            @PathVariable Long id,
            @RequestBody WorkOrderTransitionRequest body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.transition(id, body, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_TRANSITION", "工单流转",
                "woId=" + id + ", to=" + (body == null ? null : body.getToStage()),
                user, request);
        return result;
    }

    @PutMapping("/work-orders/{id}/item-outcomes")
    public Map<String, Object> applyItemOutcomes(
            @PathVariable Long id,
            @RequestBody(required = false) WorkOrderItemOutcomesRequest body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.applyItemOutcomes(id, body, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_ITEM_OUTCOME", "工单子项结论",
                "woId=" + id, user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/reassign")
    public Map<String, Object> reassign(
            @PathVariable Long id,
            @RequestBody WorkOrderReassignRequest body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.reassign(id, body, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_REASSIGN", "工单转派",
                "woId=" + id + ", assignee=" + (body == null ? null : body.getAssigneeId()),
                user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/suspend")
    public Map<String, Object> suspend(
            @PathVariable Long id,
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        String remark = body.get("remark") == null ? null : String.valueOf(body.get("remark"));
        String plan = body.get("resumePlan") == null ? null : String.valueOf(body.get("resumePlan"));
        LocalDate due = null;
        Object rawDue = body.get("resumeDueOn");
        if (rawDue != null && !String.valueOf(rawDue).isBlank()) {
            due = LocalDate.parse(String.valueOf(rawDue));
        }
        Map<String, Object> result = workOrderService.suspend(id, remark, plan, due, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_SUSPEND", "工单挂起", "woId=" + id, user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/resume")
    public Map<String, Object> resume(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.resume(id, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_RESUME", "工单恢复", "woId=" + id, user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/countersign")
    public Map<String, Object> countersign(
            @PathVariable Long id,
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        String remark = body.get("remark") == null ? null : String.valueOf(body.get("remark"));
        String toStage = body.get("toStage") == null ? null : String.valueOf(body.get("toStage"));
        List<Long> userIds = new ArrayList<>();
        Object raw = body.get("userIds");
        if (raw instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Number n) {
                    userIds.add(n.longValue());
                } else if (item != null && !String.valueOf(item).isBlank()) {
                    userIds.add(Long.parseLong(String.valueOf(item)));
                }
            }
        }
        Map<String, Object> result = workOrderService.countersign(id, remark, toStage, userIds, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_COUNTERSIGN", "工单加签",
                "woId=" + id + ", users=" + userIds + ", toStage=" + toStage, user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/approve")
    public Map<String, Object> approve(
            @PathVariable Long id,
            @RequestBody(required = false) WorkOrderApprovalDecisionRequest body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.approve(id, body, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_APPROVE", "工单审批通过", "woId=" + id, user, request);
        return result;
    }

    @PostMapping("/work-orders/{id}/reject")
    public Map<String, Object> reject(
            @PathVariable Long id,
            @RequestBody(required = false) WorkOrderApprovalDecisionRequest body,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = workOrderService.reject(id, body, user);
        opLogService.info(OpLogService.CAT_VULN, "WO_REJECT", "工单审批驳回", "woId=" + id, user, request);
        return result;
    }
}
