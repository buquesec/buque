package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.VulnFieldDefService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequiredArgsConstructor
public class VulnFieldDefController {

    private final VulnFieldDefService vulnFieldDefService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;

    @GetMapping("/api/v1/vuln-fields")
    public List<Map<String, Object>> listForForm(@RequestParam(required = false) String sourceType,
                                                 HttpServletRequest request) {
        currentUserResolver.resolve(request);
        return vulnFieldDefService.listForForm(sourceType);
    }

    @GetMapping("/api/v1/system/vuln-fields")
    public Map<String, Object> listAll(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.field-catalog");
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("coreFields", VulnFieldDefService.coreFieldViews());
        body.put("fields", vulnFieldDefService.listAll());
        return body;
    }

    @PostMapping("/api/v1/system/vuln-fields")
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.field-catalog.edit");
        Map<String, Object> saved = vulnFieldDefService.create(body);
        opLogService.info(OpLogService.CAT_SYSTEM, "VULN_FIELD_CREATE", "新增漏洞字段",
                "key=" + saved.get("fieldKey"), op, request);
        return saved;
    }

    @PutMapping("/api/v1/system/vuln-fields/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.field-catalog.edit");
        Map<String, Object> saved = vulnFieldDefService.update(id, body);
        opLogService.info(OpLogService.CAT_SYSTEM, "VULN_FIELD_UPDATE", "更新漏洞字段",
                "id=" + id + ", key=" + saved.get("fieldKey"), op, request);
        return saved;
    }

    @DeleteMapping("/api/v1/system/vuln-fields/{id}")
    public Map<String, Object> delete(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.field-catalog.edit");
        vulnFieldDefService.delete(id);
        opLogService.info(OpLogService.CAT_SYSTEM, "VULN_FIELD_DELETE", "删除漏洞字段", "id=" + id, op, request);
        return Map.of("ok", true);
    }
}
