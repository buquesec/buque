package com.vuln.platform.web;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.VulnBaselineService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/vuln-baselines")
@RequiredArgsConstructor
public class VulnBaselineController {

    private final VulnBaselineService baselineService;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;

    @GetMapping
    public Page<Map<String, Object>> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String scopeType,
            @RequestParam(required = false) Long scopeId,
            @RequestParam(required = false) String keyword) {
        ScopeType st = parseScope(scopeType);
        return baselineService.search(status, st, scopeId, keyword, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100)))
                .map(baselineService::toView);
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user,
                "discovery.tasks.baseline", "vuln.list.baseline", "vuln.detail.baseline", "vuln.baseline.manage");
        String name = str(body.get("name"));
        ScopeType scopeType = parseScope(str(body.get("scopeType")));
        if (scopeType == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopeType required");
        }
        Long scopeId = longVal(body.get("scopeId"));
        String description = str(body.get("description"));
        Long sourceScanTaskId = longVal(body.get("sourceScanTaskId"));
        return baselineService.toView(baselineService.create(name, scopeType, scopeId, description, sourceScanTaskId, user));
    }

    @GetMapping("/{id}")
    public Map<String, Object> detail(@PathVariable Long id) {
        return baselineService.toView(baselineService.get(id));
    }

    @PatchMapping("/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        ScopeType st = body.containsKey("scopeType") ? parseScope(str(body.get("scopeType"))) : null;
        Long scopeId = body.containsKey("scopeId") ? longVal(body.get("scopeId")) : null;
        String status = body.containsKey("status") ? str(body.get("status")) : null;
        return baselineService.toView(baselineService.update(
                id, str(body.get("name")), str(body.get("description")), st, scopeId, status, user));
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id) {
        baselineService.delete(id);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        return m;
    }

    @GetMapping("/{id}/items")
    public Page<Map<String, Object>> items(
            @PathVariable Long id,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return baselineService.listItems(id, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200)))
                .map(item -> {
                    Vulnerability v = vulnerabilityRepository.findById(item.getVulnerabilityId()).orElse(null);
                    return baselineService.toItemView(item, v);
                });
    }

    @PostMapping("/{id}/items")
    public Map<String, Object> addItem(@PathVariable Long id, @RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user,
                "discovery.tasks.baseline", "vuln.list.baseline", "vuln.detail.baseline", "vuln.baseline.manage");
        Long vulnId = longVal(body.get("vulnerabilityId"));
        if (vulnId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vulnerabilityId required");
        }
        LocalDate planFixAt = parseDate(body.get("planFixAt"));
        String planNote = str(body.get("planNote"));
        VulnBaselineItem item = baselineService.addItem(id, vulnId, planFixAt, planNote, user);
        Vulnerability v = vulnerabilityRepository.findById(vulnId).orElse(null);
        return baselineService.toItemView(item, v);
    }

    @PostMapping("/{id}/items/batch")
    public Map<String, Object> addItemsBatch(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                             HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user,
                "discovery.tasks.baseline", "vuln.list.baseline", "vuln.detail.baseline", "vuln.baseline.manage");
        @SuppressWarnings("unchecked")
        List<Object> rawIds = body.get("vulnerabilityIds") instanceof List<?> l ? (List<Object>) l : List.of();
        List<Long> ids = rawIds.stream().map(this::longVal).filter(x -> x != null).toList();
        LocalDate planFixAt = parseDate(body.get("planFixAt"));
        String planNote = str(body.get("planNote"));
        return baselineService.addItemsBatch(id, ids, planFixAt, planNote, user);
    }

    @PatchMapping("/{id}/items/{vulnId}")
    public Map<String, Object> updateItem(@PathVariable Long id, @PathVariable Long vulnId,
                                          @RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        LocalDate planFixAt = body.containsKey("planFixAt") ? parseDate(body.get("planFixAt")) : null;
        String planNote = body.containsKey("planNote") ? str(body.get("planNote")) : null;
        VulnBaselineItem item = baselineService.updateItem(id, vulnId, planFixAt, planNote, user);
        Vulnerability v = vulnerabilityRepository.findById(vulnId).orElse(null);
        return baselineService.toItemView(item, v);
    }

    @DeleteMapping("/{id}/items/{vulnId}")
    public Map<String, Object> removeItem(@PathVariable Long id, @PathVariable Long vulnId, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        baselineService.removeItem(id, vulnId, user);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        return m;
    }

    private ScopeType parseScope(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return ScopeType.valueOf(raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid scopeType");
        }
    }

    private String str(Object o) {
        return o == null ? null : String.valueOf(o);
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

    private LocalDate parseDate(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            return LocalDate.parse(s.length() > 10 ? s.substring(0, 10) : s);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "planFixAt invalid");
        }
    }
}
