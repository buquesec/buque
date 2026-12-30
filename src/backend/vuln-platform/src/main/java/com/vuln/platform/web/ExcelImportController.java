package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.ExcelImportService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system")
@RequiredArgsConstructor
public class ExcelImportController {

    private final ExcelImportService excelImportService;
    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;
    private final OpLogService opLogService;

    @GetMapping("/org-units/import-template")
    public ResponseEntity<byte[]> orgTemplate() {
        byte[] bytes = excelImportService.buildOrgTemplate();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"org-import-template.xlsx\"")
                .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(bytes);
    }

    @PostMapping(value = "/org-units/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importOrg(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.org.import");
        ExcelImportService.ImportResult result = excelImportService.importOrgUnits(file);
        opLogService.info(OpLogService.CAT_ORG, "IMPORT_ORG", "导入组织架构",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                op, request);
        return toMap(result);
    }

    @GetMapping("/users/import-template")
    public ResponseEntity<byte[]> userTemplate() {
        byte[] bytes = excelImportService.buildUserTemplate();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"user-import-template.xlsx\"")
                .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(bytes);
    }

    @PostMapping(value = "/users/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importUsers(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.users.import");
        ExcelImportService.ImportResult result = excelImportService.importUsers(file);
        opLogService.info(OpLogService.CAT_USER, "IMPORT_USER", "导入人员",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                op, request);
        return toMap(result);
    }

    private static Map<String, Object> toMap(ExcelImportService.ImportResult result) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("success", result.success());
        m.put("skipped", result.skipped());
        m.put("failed", result.failed());
        m.put("errors", result.errors());
        return m;
    }
}
