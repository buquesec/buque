package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.RemediationReportService;
import com.vuln.platform.web.dto.RemReportLaunchRequest;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class RemediationReportController {

    private final RemediationReportService remediationReportService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;

    @PostMapping("/vulnerabilities/remediation-reports/preview")
    public Map<String, Object> preview(@RequestBody RemReportLaunchRequest body, HttpServletRequest request) {
        // Deprecated alias → batch work-order launch preview
        SysUser user = currentUserResolver.resolve(request);
        return remediationReportService.preview(body, user);
    }

    @PostMapping("/vulnerabilities/remediation-reports")
    public Map<String, Object> launch(@RequestBody RemReportLaunchRequest body, HttpServletRequest request) {
        // Deprecated alias → batch work-order launch
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = remediationReportService.launch(body, user);
        opLogService.info(OpLogService.CAT_VULN, "LAUNCH_BATCH_WO", "批量发起处置工单",
                "ticketNo=" + result.get("ticketNo")
                        + ", success=" + result.get("successCount")
                        + ", skipped=" + result.get("skippedCount"),
                user, request);
        return result;
    }

    @GetMapping("/vulnerabilities/remediation-reports/{id}")
    public Map<String, Object> detail(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return remediationReportService.detail(id, user);
    }

    @GetMapping("/vulnerabilities/remediation-reports")
    public Page<Map<String, Object>> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) Long appSubsystemId,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return remediationReportService.list(appSubsystemId, page, size, user);
    }
}
