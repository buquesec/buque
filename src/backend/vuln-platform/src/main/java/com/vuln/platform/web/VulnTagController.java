package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.VulnTagService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/vuln-tags")
@RequiredArgsConstructor
public class VulnTagController {

    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;
    private final VulnTagService vulnTagService;

    @GetMapping
    public List<Map<String, Object>> list(@RequestParam(defaultValue = "false") boolean enabledOnly,
                                           HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "vuln.list", "vuln.detail", "system.vuln-tags",
                "vuln.list.edit", "vuln.detail.edit");
        return vulnTagService.list(enabledOnly).stream().map(vulnTagService::toView).toList();
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        boolean catalog = body != null && Boolean.TRUE.equals(body.get("catalog"));
        String name = body == null || body.get("name") == null ? null : String.valueOf(body.get("name"));
        String color = body == null || body.get("color") == null ? null : String.valueOf(body.get("color"));
        return vulnTagService.toView(vulnTagService.create(name, color, user, catalog));
    }

    @PutMapping("/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        String name = body != null && body.containsKey("name") ? String.valueOf(body.get("name")) : null;
        String color = body != null && body.containsKey("color") ? String.valueOf(body.get("color")) : null;
        Boolean enabled = null;
        if (body != null && body.get("enabled") instanceof Boolean flag) {
            enabled = flag;
        }
        return vulnTagService.toView(vulnTagService.update(id, name, color, enabled, user));
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        vulnTagService.delete(id, user);
        return Map.of("ok", true);
    }
}
