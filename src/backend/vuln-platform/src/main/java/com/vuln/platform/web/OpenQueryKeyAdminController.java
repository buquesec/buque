package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.OpenQueryKeyAdminService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** 人员维护里发放、停用、查看调用密钥。走登录会话。 */
@RestController
@RequestMapping("/api/v1/system")
@RequiredArgsConstructor
public class OpenQueryKeyAdminController {

    private final CurrentUserResolver currentUserResolver;
    private final OpenQueryKeyAdminService adminService;

    @GetMapping("/open-integrations")
    public List<Map<String, Object>> listIntegrations(HttpServletRequest request) {
        adminService.requirePlatformAdmin(currentUserResolver.resolve(request));
        return adminService.listIntegrations();
    }

    @PostMapping("/open-integrations")
    public Map<String, Object> createIntegration(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        adminService.requirePlatformAdmin(op);
        String name = body == null || body.get("name") == null ? "" : String.valueOf(body.get("name"));
        return adminService.createIntegration(op, name);
    }

    @GetMapping("/open-query-keys")
    public List<Map<String, Object>> listKeys(HttpServletRequest request) {
        adminService.requirePlatformAdmin(currentUserResolver.resolve(request));
        return adminService.listKeys();
    }

    @PostMapping("/users/{userId}/open-query-keys")
    public Map<String, Object> issueForUser(@PathVariable Long userId, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        adminService.requirePlatformAdmin(op);
        return adminService.issueForUser(op, userId);
    }

    @PostMapping("/open-integrations/{id}/open-query-keys")
    public Map<String, Object> issueForIntegration(
            @PathVariable Long id,
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        adminService.requirePlatformAdmin(op);
        return adminService.issueForIntegration(op, id, body);
    }

    @PostMapping("/open-query-keys/{id}/disable")
    public Map<String, Object> disable(@PathVariable Long id, HttpServletRequest request) {
        adminService.requirePlatformAdmin(currentUserResolver.resolve(request));
        return adminService.disable(id);
    }
}
