package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.ExcelImportService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.RegulatoryCatalog;
import com.vuln.platform.service.RegulatoryVulnService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/regulatory-vulns")
@RequiredArgsConstructor
public class RegulatoryVulnController {

    private final RegulatoryVulnService regulatoryVulnService;
    private final ExcelImportService excelImportService;
    private final OpLogService opLogService;
    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;

    @GetMapping("/import-template")
    public ResponseEntity<byte[]> importTemplate(HttpServletRequest request) {
        requireManage(request);
        byte[] bytes = excelImportService.buildRegulatoryTemplate();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"regulatory-vuln-import-template.xlsx\"")
                .contentType(MediaType.parseMediaType(
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(bytes);
    }

    @PostMapping(value = "/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importExcel(
            @RequestParam("file") MultipartFile file,
            HttpServletRequest request) {
        SysUser user = requireManage(request);
        ExcelImportService.ImportResult result = excelImportService.importRegulatoryVulns(file, user);
        opLogService.info(OpLogService.CAT_VULN, "IMPORT_REGULATORY", "导入监管漏洞",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                user, request);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("success", result.success());
        m.put("skipped", result.skipped());
        m.put("failed", result.failed());
        m.put("errors", result.errors());
        return m;
    }

    @GetMapping("/options")
    public Map<String, Object> options() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("agencies", RegulatoryCatalog.agencyOptions());
        m.put("sourceTypes", RegulatoryCatalog.sourceOptions());
        m.put("severities", RegulatoryCatalog.severityOptions());
        m.put("statuses", RegulatoryCatalog.statusOptions());
        return m;
    }

    @GetMapping
    public Page<Map<String, Object>> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String agency,
            @RequestParam(required = false) String sourceType,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer applyYear,
            @RequestParam(required = false) String batchLabel,
            @RequestParam(required = false) String issuedFrom,
            @RequestParam(required = false) String issuedTo,
            HttpServletRequest request) {
        requireView(request);
        return regulatoryVulnService.search(
                        keyword, agency, sourceType, severity, status, applyYear, batchLabel,
                        parseDay(issuedFrom), parseDay(issuedTo),
                        PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100)))
                .map(regulatoryVulnService::toView);
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = requireManage(request);
        return regulatoryVulnService.toView(regulatoryVulnService.create(body, user));
    }

    @PostMapping("/batch")
    public Map<String, Object> createBatch(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = requireManage(request);
        Object raw = body == null ? null : body.get("items");
        if (!(raw instanceof List<?> list) || list.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一条要入库的漏洞");
        }
        if (list.size() > 40) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单次最多入库 40 条");
        }
        int success = 0;
        int skipped = 0;
        int failed = 0;
        List<String> errors = new java.util.ArrayList<>();
        List<Map<String, Object>> created = new java.util.ArrayList<>();
        int i = 0;
        for (Object row : list) {
            i++;
            if (!(row instanceof Map<?, ?> map)) {
                failed++;
                errors.add("第" + i + "条：格式无效");
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> item = (Map<String, Object>) map;
            String label = firstNonBlank(str(item.get("regNo")), str(item.get("title")), "第" + i + "条");
            try {
                created.add(regulatoryVulnService.toView(regulatoryVulnService.create(item, user)));
                success++;
            } catch (ResponseStatusException e) {
                String reason = e.getReason() == null ? e.getStatusCode().toString() : e.getReason();
                if (e.getStatusCode() == HttpStatus.CONFLICT) {
                    skipped++;
                    errors.add(label + "：编号已存在，已跳过");
                } else {
                    failed++;
                    errors.add(label + "：" + reason);
                }
            } catch (Exception e) {
                failed++;
                errors.add(label + "：" + e.getMessage());
            }
        }
        opLogService.info(OpLogService.CAT_VULN, "BATCH_CREATE_REGULATORY", "批量创建监管漏洞",
                "success=" + success + ", skipped=" + skipped + ", failed=" + failed, user, request);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", success);
        out.put("skipped", skipped);
        out.put("failed", failed);
        out.put("errors", errors);
        out.put("created", created);
        return out;
    }

    private static String str(Object v) {
        return v == null ? "" : String.valueOf(v).trim();
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) {
            return "";
        }
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return "";
    }

    @GetMapping("/by-vulnerability/{vulnId}")
    public List<Map<String, Object>> byVulnerability(@PathVariable Long vulnId, HttpServletRequest request) {
        requireViewOrVuln(request);
        return regulatoryVulnService.listHitsByVulnerability(vulnId).stream()
                .map(regulatoryVulnService::toHitView)
                .toList();
    }

    @GetMapping("/{id}")
    public Map<String, Object> detail(@PathVariable Long id, HttpServletRequest request) {
        requireView(request);
        return regulatoryVulnService.toView(regulatoryVulnService.get(id));
    }

    @PatchMapping("/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser user = requireManage(request);
        return regulatoryVulnService.toView(regulatoryVulnService.update(id, body, user));
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id, HttpServletRequest request) {
        requireManage(request);
        regulatoryVulnService.delete(id);
        return Map.of("ok", true);
    }

    @PostMapping("/{id}/match")
    public Map<String, Object> match(@PathVariable Long id, HttpServletRequest request) {
        requireManage(request);
        return regulatoryVulnService.rematchHits(id);
    }

    @GetMapping("/{id}/hits")
    public Page<Map<String, Object>> hits(
            @PathVariable Long id,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            HttpServletRequest request) {
        requireView(request);
        return regulatoryVulnService.listHits(id, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200)))
                .map(regulatoryVulnService::toHitView);
    }

    @PostMapping("/{id}/hits")
    public Map<String, Object> addHit(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser user = requireManage(request);
        Long vulnId = longVal(body.get("vulnerabilityId"));
        if (vulnId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vulnerabilityId required");
        }
        return regulatoryVulnService.toHitView(regulatoryVulnService.addManualHit(id, vulnId, user));
    }

    @DeleteMapping("/{id}/hits/{vulnId}")
    public Map<String, Object> removeHit(@PathVariable Long id, @PathVariable Long vulnId,
                                         HttpServletRequest request) {
        requireManage(request);
        regulatoryVulnService.removeHit(id, vulnId);
        return Map.of("ok", true);
    }

    private void requireView(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "vuln.regulatory", "vuln.regulatory.manage");
    }

    private void requireViewOrVuln(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user,
                "vuln.regulatory", "vuln.regulatory.manage", "vuln.list", "vuln.detail");
    }

    private SysUser requireManage(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "vuln.regulatory.manage");
        return user;
    }

    private static LocalDate parseDay(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            String v = raw.trim();
            return LocalDate.parse(v.length() > 10 ? v.substring(0, 10) : v);
        } catch (DateTimeParseException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "日期格式无效，请用 yyyy-MM-dd");
        }
    }

    private Long longVal(Object o) {
        if (o == null) {
            return null;
        }
        if (o instanceof Number n) {
            return n.longValue();
        }
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
