package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.CleansingProfileService;
import com.vuln.platform.service.MenuPermissionService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/cleansing-profiles")
@RequiredArgsConstructor
public class CleansingProfileController {

    private final CleansingProfileService cleansingProfileService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;

    @GetMapping
    public List<Map<String, Object>> list(HttpServletRequest request) {
        currentUserResolver.resolve(request);
        return cleansingProfileService.listViews();
    }

    @GetMapping("/meta")
    public Map<String, Object> meta(HttpServletRequest request) {
        currentUserResolver.resolve(request);
        return cleansingProfileService.meta();
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable Long id, HttpServletRequest request) {
        currentUserResolver.resolve(request);
        return cleansingProfileService.getView(id);
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.cleansing.edit");
        return cleansingProfileService.create(body);
    }

    @PutMapping("/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.cleansing.edit");
        return cleansingProfileService.update(id, body);
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.cleansing.edit");
        cleansingProfileService.delete(id);
        return Map.of("ok", true);
    }

    @PutMapping("/{id}/rules")
    public List<Map<String, Object>> replaceRules(@PathVariable Long id, @RequestBody List<Map<String, Object>> rules,
                                                  HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.cleansing.edit");
        return cleansingProfileService.replaceRules(id, rules);
    }
}
