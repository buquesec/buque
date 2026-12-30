package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.excel.ExcelTheme;
import com.vuln.platform.excel.ExcelTheme.Kv;
import com.vuln.platform.excel.ExcelTheme.Metric;
import com.vuln.platform.repository.*;
import com.vuln.platform.util.UserLabels;
import lombok.RequiredArgsConstructor;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayOutputStream;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * 工单「漏洞整改清单」xlsx：发起时固化，下载只读快照，不随后续状态变更。
 */
@Service
@RequiredArgsConstructor
public class WorkOrderChecklistService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter DT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter FILE_TS = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private final WorkOrderRepository workOrderRepository;
    private final WorkOrderItemRepository workOrderItemRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final OrgUnitRepository orgUnitRepository;
    private final SourceTypeRepository sourceTypeRepository;
    private final SysUserRepository sysUserRepository;
    private final WorkflowRepository workflowRepository;
    private final ExportReportService exportReportService;
    private final com.vuln.platform.storage.StoredFiles storedFiles;

    /** 工单创建后调用：按当时漏洞快照生成并落盘。已存在则跳过（不覆盖）。 */
    @Transactional
    public void generateAndStore(WorkOrder wo, List<Vulnerability> vulns, SysUser actor) {
        if (wo == null || wo.getId() == null) {
            return;
        }
        if (wo.getChecklistFileName() != null && !wo.getChecklistFileName().isBlank()) {
            if (storedFiles.exists(checklistKey(wo.getChecklistFileName()))) {
                exportReportService.registerWorkOrderIfAbsent(wo, vulns == null ? 0 : vulns.size(), actor);
                return;
            }
        }
        try {
            OffsetDateTime generatedAt = OffsetDateTime.now();
            wo.setChecklistGeneratedAt(generatedAt);
            byte[] bytes = buildXlsx(wo, vulns == null ? List.of() : vulns, actor, true);
            String stored = "wo-" + wo.getId() + "-checklist.xlsx";
            storedFiles.putNew(checklistKey(stored), bytes, "对象存储不通，报告没有生成。");
            wo.setChecklistFileName(stored);
            workOrderRepository.save(wo);
            exportReportService.registerWorkOrderIfAbsent(wo, vulns == null ? 0 : vulns.size(), actor);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR,
                    "生成漏洞整改清单失败：" + e.getMessage());
        }
    }

    /**
     * 读取已固化清单。历史工单若尚无文件，则按当前漏洞补生成一次并固化，之后不再更新。
     */
    @Transactional
    public byte[] readStored(WorkOrder wo, SysUser viewer) {
        if (wo.getChecklistFileName() != null && !wo.getChecklistFileName().isBlank()) {
            String key = checklistKey(wo.getChecklistFileName());
            if (storedFiles.exists(key)) {
                byte[] bytes = storedFiles.read(key, "读取漏洞整改清单失败");
                exportReportService.registerWorkOrderIfAbsent(wo, 0, viewer);
                return bytes;
            }
        }
        // 存量工单补生成一次
        List<Vulnerability> vulns = loadVulns(wo);
        generateAndStore(wo, vulns, viewer);
        return storedFiles.read(checklistKey(wo.getChecklistFileName()), "读取漏洞整改清单失败");
    }

    public String downloadFilename(WorkOrder wo) {
        String no = wo.getTicketNo() == null ? String.valueOf(wo.getId()) : wo.getTicketNo();
        OffsetDateTime at = wo.getChecklistGeneratedAt() != null ? wo.getChecklistGeneratedAt() : OffsetDateTime.now();
        return "漏洞整改清单-" + no + "-" + FILE_TS.format(at.atZoneSameInstant(ZONE)) + ".xlsx";
    }

    private static String checklistKey(String fileName) {
        return "work-order-checklists/" + fileName;
    }

    private List<Vulnerability> loadVulns(WorkOrder wo) {
        List<WorkOrderItem> items = workOrderItemRepository.findByWorkOrderIdAndActiveTrueOrderByIdAsc(wo.getId());
        if (items.isEmpty()) {
            items = workOrderItemRepository.findByWorkOrderIdOrderByIdAsc(wo.getId());
        }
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

    private byte[] buildXlsx(WorkOrder wo, List<Vulnerability> vulns, SysUser actor, boolean atLaunch)
            throws Exception {
        try (XSSFWorkbook wb = new XSSFWorkbook()) {
            ExcelTheme theme = ExcelTheme.of(wb);
            writeCover(theme, wo, vulns, actor, atLaunch);
            writeDetail(theme, vulns);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            wb.write(bos);
            return bos.toByteArray();
        }
    }

    private void writeCover(ExcelTheme theme, WorkOrder wo, List<Vulnerability> vulns, SysUser actor, boolean atLaunch) {
        Map<String, Long> sevCount = vulns.stream()
                .collect(Collectors.groupingBy(
                        v -> v.getSeverityLevel() == null ? "UNKNOWN" : v.getSeverityLevel().toUpperCase(Locale.ROOT),
                        LinkedHashMap::new,
                        Collectors.counting()));
        String sevSummary = sevCount.entrySet().stream()
                .map(e -> severityLabel(e.getKey()) + " " + e.getValue() + " 条")
                .collect(Collectors.joining("；"));

        String workflowName = wo.getWorkflowId() == null ? "—"
                : workflowRepository.findById(wo.getWorkflowId()).map(Workflow::getName).orElse("—");
        String assignee = displayUser(wo.getAssigneeId());
        String creator = displayUser(wo.getCreatedBy());
        String generatedBy = UserLabels.format(actor);
        String appHint = firstAppHint(vulns);
        OffsetDateTime generatedAt = wo.getChecklistGeneratedAt() != null
                ? wo.getChecklistGeneratedAt()
                : (wo.getCreatedAt() != null ? wo.getCreatedAt() : OffsetDateTime.now());

        XSSFSheet sheet = theme.workbook().createSheet("封面");
        theme.writeCover(sheet, "漏洞整改清单",
                atLaunch ? "工单发起时固化，不随后续状态变更" : "补生成快照，不随后续状态变更",
                List.of(
                        new Kv("清单标题", wo.getTitle()),
                        new Kv("工单号", wo.getTicketNo()),
                        new Kv("发起时阶段", nullToDash(wo.getCurrentStageCode())),
                        new Kv("发起时处置状态", dispositionLabel(wo.getDispositionStatus())),
                        new Kv("流程", workflowName),
                        new Kv("当前处理人", assignee),
                        new Kv("发起人", creator),
                        new Kv("关联资产", appHint),
                        new Kv("工单创建时间", formatDt(wo.getCreatedAt())),
                        new Kv("清单生成时间", formatDt(generatedAt)),
                        new Kv(atLaunch ? "生成人" : "补生成操作人", generatedBy == null ? "—" : generatedBy)
                ),
                List.of(
                        new Metric("漏洞总数", String.valueOf(vulns.size())),
                        new Metric("级别分布", sevSummary.isBlank() ? "—" : sevSummary)
                ),
                "内部资料 · 仅供工作使用");
    }

    private void writeDetail(ExcelTheme theme, List<Vulnerability> vulns) {
        List<String> headers = List.of(
                "序号", "漏洞ID", "标题", "严重级别", "处置状态", "CVSS", "CWE", "CVE", "第三方编号",
                "漏洞类型", "来源类型", "位置", "部门", "项目", "应用系统", "系统模块",
                "受影响组件", "描述", "影响", "修复建议", "证据", "参考链接", "发现时间", "更新时间"
        );
        Map<Long, String> systems = appSystemRepository.findAll().stream()
                .collect(Collectors.toMap(AppSystem::getId, AppSystem::getName, (a, b) -> a));
        Map<Long, String> subsystems = appSubsystemRepository.findAll().stream()
                .collect(Collectors.toMap(AppSubsystem::getId, AppSubsystem::getName, (a, b) -> a));
        Map<Long, String> projects = projectAssetRepository.findAll().stream()
                .collect(Collectors.toMap(ProjectAsset::getId, ProjectAsset::getName, (a, b) -> a));
        Map<Long, String> orgs = orgUnitRepository.findAll().stream()
                .collect(Collectors.toMap(OrgUnit::getId, OrgUnit::getName, (a, b) -> a));
        Map<Long, String> sources = sourceTypeRepository.findAll().stream()
                .collect(Collectors.toMap(SourceType::getId, SourceType::getName, (a, b) -> a));

        List<String[]> rows = new ArrayList<>();
        int seq = 1;
        for (Vulnerability v : vulns) {
            rows.add(new String[]{
                    String.valueOf(seq++),
                    String.valueOf(v.getId()),
                    nullToEmpty(v.getTitle()),
                    severityLabel(v.getSeverityLevel()),
                    dispositionLabel(v.getDispositionStatus()),
                    v.getCvssScore() == null ? "" : v.getCvssScore().toPlainString(),
                    nullToEmpty(v.getCweId()),
                    nullToEmpty(v.getCveId()),
                    nullToEmpty(v.getVendorVulnId()),
                    nullToEmpty(v.getVulnType()),
                    v.getSourceTypeId() == null ? "" : sources.getOrDefault(v.getSourceTypeId(), String.valueOf(v.getSourceTypeId())),
                    nullToEmpty(v.getLocation()),
                    resolveOrg(v, orgs),
                    v.getProjectAssetId() == null ? "" : projects.getOrDefault(v.getProjectAssetId(), ""),
                    v.getAppSystemId() == null ? "" : systems.getOrDefault(v.getAppSystemId(), ""),
                    v.getAppSubsystemId() == null ? "" : subsystems.getOrDefault(v.getAppSubsystemId(), ""),
                    nullToEmpty(v.getAffectedComponent()),
                    nullToEmpty(v.getDescription()),
                    nullToEmpty(v.getImpact()),
                    nullToEmpty(v.getRemediation()),
                    nullToEmpty(v.getEvidence()),
                    nullToEmpty(v.getReferencesText()),
                    formatDt(v.getDiscoveredAt() != null ? v.getDiscoveredAt() : v.getCreatedAt()),
                    formatDt(v.getUpdatedAt())
            });
        }
        int[] widths = {
                1800, 2800, 8000, 2800, 2800, 2000, 2400, 3200, 3600,
                3200, 2800, 5000, 3600, 4000, 4000, 4000,
                4000, 10000, 8000, 10000, 8000, 8000, 4200, 4200
        };
        String[] total = new String[headers.size()];
        total[0] = "合计";
        total[1] = String.valueOf(vulns.size());
        XSSFSheet sheet = theme.workbook().createSheet("漏洞详情");
        theme.writeTable(sheet, "漏洞详情", "发起时固化 · 共 " + vulns.size() + " 条",
                headers, rows, total, widths);
    }


    private String firstAppHint(List<Vulnerability> vulns) {
        if (vulns.isEmpty()) {
            return "-";
        }
        Vulnerability v = vulns.get(0);
        String sys = v.getAppSystemId() == null ? null
                : appSystemRepository.findById(v.getAppSystemId()).map(AppSystem::getName).orElse(null);
        String sub = v.getAppSubsystemId() == null ? null
                : appSubsystemRepository.findById(v.getAppSubsystemId()).map(AppSubsystem::getName).orElse(null);
        if (sys != null && sub != null) {
            return sys + " / " + sub;
        }
        if (sys != null) {
            return sys;
        }
        if (sub != null) {
            return sub;
        }
        return resolveOrg(v, orgUnitRepository.findAll().stream()
                .collect(Collectors.toMap(OrgUnit::getId, OrgUnit::getName, (a, b) -> a)));
    }

    private static String resolveOrg(Vulnerability v, Map<Long, String> orgs) {
        if (v.getOrgUnitName() != null && !v.getOrgUnitName().isBlank()) {
            return v.getOrgUnitName();
        }
        if (v.getOrgUnitId() != null) {
            return orgs.getOrDefault(v.getOrgUnitId(), String.valueOf(v.getOrgUnitId()));
        }
        return "";
    }

    private String displayUser(Long userId) {
        if (userId == null) {
            return "-";
        }
        return sysUserRepository.findById(userId).map(UserLabels::format).orElse("#" + userId);
    }

    private static String severityLabel(String code) {
        if (code == null) return "-";
        return switch (code.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "超危";
            case "HIGH" -> "高危";
            case "MEDIUM" -> "中危";
            case "LOW" -> "低危";
            case "INFO" -> "信息";
            default -> code;
        };
    }

    private static String dispositionLabel(String code) {
        if (code == null) return "-";
        return switch (code.toUpperCase(Locale.ROOT)) {
            case "PENDING" -> "未处置";
            case "IN_PROGRESS" -> "处置中";
            case "FIXED" -> "已修复";
            case "CLOSED" -> "已关闭";
            case "FALSE_POSITIVE" -> "误报";
            case "ACCEPTED" -> "风险接受";
            default -> code;
        };
    }

    private static String formatDt(OffsetDateTime t) {
        if (t == null) return "";
        return DT.format(t.atZoneSameInstant(ZONE));
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String nullToDash(String s) {
        return s == null || s.isBlank() ? "-" : s;
    }
}
