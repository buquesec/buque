package com.vuln.platform.web;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnWhitelistRule;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.VulnWhitelistService;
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

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class VulnWhitelistController {

    private final VulnWhitelistService whitelistService;
    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;

    @GetMapping("/vuln-whitelist")
    public Page<Map<String, Object>> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String keyword) {
        return whitelistService.search(status, keyword, PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100)))
                .map(whitelistService::toView);
    }

    @GetMapping("/vuln-whitelist/{id}")
    public Map<String, Object> detail(@PathVariable Long id) {
        return whitelistService.toView(whitelistService.get(id));
    }

    @PostMapping("/vuln-whitelist")
    public Object create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        boolean allowPermanent = menuPermissionService.hasAny(user.getId(), "vuln.whitelist.permanent");
        OffsetDateTime expiresAt = parseExpires(body.get("expiresAt"));
        String reason = str(body.get("reason"));
        String matchType = str(body.get("matchType"));
        if (matchType == null || matchType.isBlank()) {
            matchType = "SINGLE_VULN";
        }
        if ("SINGLE_VULN".equalsIgnoreCase(matchType)) {
            List<Long> vulnIds = longList(body.get("matchVulnerabilityIds"));
            if (vulnIds == null || vulnIds.isEmpty()) {
                Long vulnId = longVal(body.get("matchVulnerabilityId"));
                if (vulnId == null) {
                    vulnId = longVal(body.get("vulnerabilityId"));
                }
                if (vulnId != null) {
                    vulnIds = List.of(vulnId);
                }
            }
            if (vulnIds == null || vulnIds.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个漏洞");
            }
            ScopeType preferredScope = null;
            String scopeRaw = str(body.get("scopeType"));
            if (scopeRaw != null && !scopeRaw.isBlank()) {
                preferredScope = parseScope(scopeRaw);
            }
            List<Long> systemIds = longList(body.get("scopeAppSystemIds"));
            if (systemIds == null || systemIds.isEmpty()) {
                Long one = longVal(body.get("scopeAppSystemId"));
                systemIds = one == null ? List.of() : List.of(one);
            }
            List<Long> subsystemIds = longList(body.get("scopeAppSubsystemIds"));
            if (subsystemIds == null || subsystemIds.isEmpty()) {
                Long one = longVal(body.get("scopeAppSubsystemId"));
                subsystemIds = one == null ? List.of() : List.of(one);
            }
            if (preferredScope != null || !systemIds.isEmpty() || !subsystemIds.isEmpty()) {
                if (preferredScope == null) {
                    preferredScope = !subsystemIds.isEmpty() ? ScopeType.APP_SUBSYSTEM : ScopeType.APP_SYSTEM;
                }
                return batchResult(whitelistService.createSingleVulnsBatch(
                        vulnIds, expiresAt, reason, allowPermanent, user,
                        preferredScope, systemIds, subsystemIds));
            }
            // 无显式范围：按漏洞自身资产派生（详情页快捷加白等）
            if (vulnIds.size() == 1) {
                return whitelistService.toView(
                        whitelistService.createSingleVuln(vulnIds.get(0), expiresAt, reason, allowPermanent, user));
            }
            List<VulnWhitelistRule> created = new ArrayList<>();
            for (Long vid : vulnIds) {
                created.add(whitelistService.createSingleVuln(vid, expiresAt, reason, allowPermanent, user));
            }
            return batchResult(created);
        }
        List<Long> subsystemIds = longList(body.get("scopeAppSubsystemIds"));
        if (subsystemIds != null && !subsystemIds.isEmpty()) {
            return batchResult(whitelistService.createRulesForSubsystems(
                    subsystemIds,
                    matchType,
                    str(body.get("matchCve")),
                    str(body.get("matchVendorVulnId")),
                    str(body.get("matchFingerprint")),
                    str(body.get("matchVulnType")),
                    str(body.get("matchToolInstanceId")),
                    longVal(body.get("matchVulnerabilityId")),
                    expiresAt,
                    reason,
                    str(body.get("title")),
                    allowPermanent,
                    user));
        }
        List<Long> systemIds = longList(body.get("scopeAppSystemIds"));
        if (systemIds != null && !systemIds.isEmpty()) {
            return batchResult(whitelistService.createRulesForSystems(
                    systemIds,
                    matchType,
                    str(body.get("matchCve")),
                    str(body.get("matchVendorVulnId")),
                    str(body.get("matchFingerprint")),
                    str(body.get("matchVulnType")),
                    str(body.get("matchToolInstanceId")),
                    longVal(body.get("matchVulnerabilityId")),
                    expiresAt,
                    reason,
                    str(body.get("title")),
                    allowPermanent,
                    user));
        }
        ScopeType scopeType = parseScope(str(body.get("scopeType")));
        VulnWhitelistRule rule = whitelistService.createRule(
                scopeType,
                longVal(body.get("scopeProjectId")),
                longVal(body.get("scopeAppSystemId")),
                longVal(body.get("scopeAppSubsystemId")),
                matchType,
                str(body.get("matchCve")),
                str(body.get("matchVendorVulnId")),
                str(body.get("matchFingerprint")),
                str(body.get("matchVulnType")),
                str(body.get("matchToolInstanceId")),
                longVal(body.get("matchVulnerabilityId")),
                expiresAt,
                reason,
                str(body.get("title")),
                allowPermanent,
                user);
        return whitelistService.toView(rule);
    }

    private Map<String, Object> batchResult(List<VulnWhitelistRule> rules) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("created", rules.size());
        out.put("items", rules.stream().map(whitelistService::toView).toList());
        if (!rules.isEmpty()) {
            out.putAll(whitelistService.toView(rules.get(0)));
        }
        return out;
    }

    @PostMapping("/vulnerabilities/{id}/whitelist")
    public Map<String, Object> whitelistVuln(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        boolean allowPermanent = menuPermissionService.hasAny(user.getId(), "vuln.whitelist.permanent");
        OffsetDateTime expiresAt = parseExpires(body.get("expiresAt"));
        String reason = str(body.get("reason"));
        return whitelistService.toView(
                whitelistService.createSingleVuln(id, expiresAt, reason, allowPermanent, user));
    }

    @PatchMapping("/vuln-whitelist/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        boolean allowPermanent = menuPermissionService.hasAny(user.getId(), "vuln.whitelist.permanent");
        OffsetDateTime expiresAt = body.containsKey("expiresAt") ? parseExpires(body.get("expiresAt")) : null;
        String reason = body.containsKey("reason") ? str(body.get("reason")) : null;
        return whitelistService.toView(whitelistService.update(id, expiresAt, reason, allowPermanent, user));
    }

    @PostMapping("/vuln-whitelist/{id}/revoke")
    public Map<String, Object> revoke(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return whitelistService.toView(whitelistService.revoke(id, user));
    }

    @PostMapping(value = "/vuln-whitelist/{id}/attachments", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> uploadAttachment(@PathVariable Long id,
                                                @RequestParam("file") MultipartFile file,
                                                HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        requireWrite(user);
        return whitelistService.uploadAttachment(id, file, user);
    }

    @GetMapping("/vuln-whitelist/{id}/attachments/{attachmentId}")
    public ResponseEntity<byte[]> downloadAttachment(@PathVariable Long id,
                                                     @PathVariable Long attachmentId,
                                                     HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        requireRead(user);
        byte[] bytes = whitelistService.readAttachment(id, attachmentId);
        String name = whitelistService.requireAttachment(id, attachmentId).getFileName();
        String encoded = URLEncoder.encode(name == null ? "file" : name, StandardCharsets.UTF_8).replace("+", "%20");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + encoded)
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(bytes);
    }

    @DeleteMapping("/vuln-whitelist/{id}/attachments/{attachmentId}")
    public Map<String, Object> deleteAttachment(@PathVariable Long id,
                                                @PathVariable Long attachmentId,
                                                HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        requireWrite(user);
        boolean manage = menuPermissionService.hasAny(user.getId(), "vuln.whitelist.manage");
        whitelistService.deleteAttachment(id, attachmentId, user, manage);
        return Map.of("ok", true);
    }

    private void requireWrite(SysUser user) {
        menuPermissionService.requireAny(user, "vuln.whitelist.manage", "vuln.detail.whitelist", "vuln.list.whitelist");
    }

    private void requireRead(SysUser user) {
        menuPermissionService.requireAny(user,
                "vuln.whitelist.view", "vuln.whitelist.manage", "vuln.detail.whitelist", "vuln.list.whitelist");
    }

    private ScopeType parseScope(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopeType required");
        }
        try {
            return ScopeType.valueOf(raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid scopeType");
        }
    }

    private OffsetDateTime parseExpires(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            if (s.length() <= 10) {
                return java.time.LocalDate.parse(s).atTime(23, 59, 59)
                        .atZone(java.time.ZoneId.of("Asia/Shanghai")).toOffsetDateTime();
            }
            // YYYY-MM-DD HH:mm:ss / YYYY-MM-DDTHH:mm:ss
            String norm = s.replace(' ', 'T');
            if (norm.length() == 16) {
                norm = norm + ":00";
            }
            if (!norm.contains("+") && !norm.endsWith("Z") && norm.chars().filter(ch -> ch == '-').count() <= 2) {
                return java.time.LocalDateTime.parse(norm)
                        .atZone(java.time.ZoneId.of("Asia/Shanghai")).toOffsetDateTime();
            }
            return OffsetDateTime.parse(norm);
        } catch (DateTimeParseException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "expiresAt invalid");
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
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private List<Long> longList(Object o) {
        if (o == null) {
            return null;
        }
        if (o instanceof List<?> list) {
            List<Long> out = new ArrayList<>();
            for (Object item : list) {
                Long v = longVal(item);
                if (v != null) {
                    out.add(v);
                }
            }
            return out;
        }
        Long single = longVal(o);
        return single == null ? List.of() : List.of(single);
    }
}
