package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.SystemConfig;
import com.vuln.platform.service.IngestSkipRuleService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.SystemConfigService;
import com.vuln.platform.service.PasswordPolicyService;
import com.vuln.platform.service.TaskGatePolicyService;
import com.vuln.platform.service.RegulatoryMatchRuleService;
import com.vuln.platform.service.RegulatoryVulnService;
import com.vuln.platform.service.SourceTypeService;
import com.vuln.platform.service.StatsRefreshAdminService;
import com.vuln.platform.service.VulnAutoCloseRuleService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.data.domain.Page;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system")
@RequiredArgsConstructor
public class SystemConfigController {

    private final SystemConfigService systemConfigService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;
    private final MenuPermissionService menuPermissionService;
    private final IngestSkipRuleService ingestSkipRuleService;
    private final VulnAutoCloseRuleService vulnAutoCloseRuleService;
    private final RegulatoryMatchRuleService regulatoryMatchRuleService;
    private final RegulatoryVulnService regulatoryVulnService;
    private final PasswordPolicyService passwordPolicyService;
    private final TaskGatePolicyService taskGatePolicyService;
    private final SourceTypeService sourceTypeService;
    private final StatsRefreshAdminService statsRefreshAdminService;

    @GetMapping("/branding")
    public Map<String, Object> branding() {
        return systemConfigService.toBranding(systemConfigService.require());
    }

    @GetMapping("/branding/logo")
    public ResponseEntity<Resource> brandingLogo() {
        byte[] bytes = systemConfigService.readLogoBytes();
        if (bytes == null || bytes.length == 0) {
            return ResponseEntity.notFound().build();
        }
        MediaType mediaType = MediaType.parseMediaType(systemConfigService.logoContentType());
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "public, max-age=3600")
                .contentType(mediaType)
                .body(new ByteArrayResource(bytes));
    }

    /** Public renewal when license is expired/missing (no login). */
    @PostMapping(value = "/branding/license", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importLicensePublic(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        if (systemConfigService.isLicenseValid()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "当前授权有效，请登录后在系统配置中导入");
        }
        SystemConfig saved = systemConfigService.importLicenseFile(file);
        opLogService.warn(OpLogService.CAT_SYSTEM, "IMPORT_LICENSE", "登录页导入产品授权",
                "org=" + saved.getLicenseOrg() + ", status=" + saved.getLicenseStatus()
                        + ", expireAt=" + saved.getLicenseExpireAt(), null, request);
        return systemConfigService.toBranding(saved);
    }

    @GetMapping("/config")
    public Map<String, Object> getConfig() {
        return systemConfigService.toAdminView(systemConfigService.require());
    }

    @PutMapping("/config")
    public Map<String, Object> updateConfig(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.config.editProduct");
        String name = body.get("productName") == null ? null : String.valueOf(body.get("productName"));
        String version = body.get("productVersion") == null ? null : String.valueOf(body.get("productVersion"));
        String intro = body.get("productIntro") == null ? null : String.valueOf(body.get("productIntro"));
        if (name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "产品名称不能为空");
        }
        SystemConfig saved = systemConfigService.updateProduct(name, version, intro);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_PRODUCT_INFO", "修改系统信息",
                "name=" + saved.getProductName() + ", version=" + saved.getProductVersion(), op, request);
        return systemConfigService.toAdminView(saved);
    }

    @PostMapping(value = "/config/logo", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> uploadLogo(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.config.uploadLogo");
        SystemConfig saved = systemConfigService.uploadLogo(file);
        opLogService.warn(OpLogService.CAT_SYSTEM, "UPLOAD_LOGO", "上传系统 Logo",
                "file=" + saved.getLogoFileName(), op, request);
        return systemConfigService.toAdminView(saved);
    }

    @PostMapping(value = "/config/license", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importLicense(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.config.license");
        SystemConfig saved = systemConfigService.importLicenseFile(file);
        opLogService.warn(OpLogService.CAT_SYSTEM, "IMPORT_LICENSE", "导入产品授权",
                "org=" + saved.getLicenseOrg() + ", status=" + saved.getLicenseStatus()
                        + ", expireAt=" + saved.getLicenseExpireAt(), op, request);
        return systemConfigService.toAdminView(saved);
    }

    @GetMapping("/ingest-skip-rules")
    public List<Map<String, Object>> listIngestSkipRules() {
        return ingestSkipRuleService.list();
    }

    @GetMapping("/ingest-skip-rules/primary")
    public Map<String, Object> primaryDedupRule() {
        return ingestSkipRuleService.primarySubsystemRule();
    }

    @PutMapping("/ingest-skip-rules/primary")
    public Map<String, Object> updatePrimaryDedupRule(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config.dedupRule", "system.config.dedupRule");
        boolean enabled = body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled")));
        @SuppressWarnings("unchecked")
        List<String> fields = body.get("matchFields") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList()
                : List.of();
        Map<String, Object> saved = ingestSkipRuleService.updatePrimarySubsystemRule(enabled, fields);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_DEDUP_RULE", "更新漏洞防重复规则",
                "enabled=" + enabled + ", fields=" + saved.get("matchFields"), op, request);
        return saved;
    }

    @GetMapping("/vuln-auto-close-rule")
    public Map<String, Object> autoCloseRule() {
        return vulnAutoCloseRuleService.getRule();
    }

    @PutMapping("/vuln-auto-close-rule")
    public Map<String, Object> updateAutoCloseRule(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config.dedupRule", "system.config.dedupRule");
        boolean enabled = body.get("enabled") != null && Boolean.parseBoolean(String.valueOf(body.get("enabled")));
        @SuppressWarnings("unchecked")
        List<String> fields = body.get("matchFields") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList()
                : List.of();
        Map<String, Object> saved = vulnAutoCloseRuleService.updateRule(enabled, fields);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_AUTO_CLOSE_RULE", "更新漏洞自动关闭规则",
                "enabled=" + enabled + ", fields=" + saved.get("matchFields"), op, request);
        return saved;
    }

    @GetMapping("/regulatory-match-rule")
    public Map<String, Object> regulatoryMatchRule() {
        return regulatoryMatchRuleService.getRule();
    }

    @PutMapping("/regulatory-match-rule")
    public Map<String, Object> updateRegulatoryMatchRule(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config.dedupRule", "system.config.dedupRule");
        boolean enabled = body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled")));
        List<String> fields = body.get("matchFields") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList()
                : List.of();
        Map<String, Object> saved = regulatoryMatchRuleService.updateRule(enabled, fields);
        Map<String, Object> rematch = regulatoryVulnService.rematchAll();
        saved.put("rematch", rematch);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_REGULATORY_MATCH_RULE", "更新监管漏洞自动关联规则",
                "enabled=" + enabled + ", fields=" + saved.get("matchFields")
                        + ", rematch=" + rematch, op, request);
        return saved;
    }

    @GetMapping("/source-types")
    public Map<String, Object> listSourceTypes(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config", "system.vuln-config.dedupRule", "system.config.dedupRule");
        return sourceTypeService.adminCatalog();
    }

    @PutMapping("/source-types")
    public Map<String, Object> saveSourceTypes(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config.dedupRule", "system.config.dedupRule");
        Map<String, Object> saved = sourceTypeService.saveCatalog(body);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_SOURCE_TYPES", "更新平台漏洞类型",
                "count=" + (saved.get("items") instanceof List<?> list ? list.size() : 0), op, request);
        return saved;
    }

    @GetMapping("/task-gate-policies")
    public List<Map<String, Object>> listTaskGatePolicies(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.gate", "discovery.gate.manage", "system.vuln-config.gatePolicy");
        return taskGatePolicyService.list();
    }

    @GetMapping("/task-gate-policies/{id}/triggers")
    public Page<Map<String, Object>> listTaskGateTriggers(@PathVariable Long id,
                                                          @RequestParam(defaultValue = "0") int page,
                                                          @RequestParam(defaultValue = "20") int size,
                                                          @RequestParam(required = false) String keyword,
                                                          @RequestParam(required = false) String from,
                                                          @RequestParam(required = false) String to,
                                                          HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.gate", "discovery.gate.manage", "system.vuln-config.gatePolicy");
        return taskGatePolicyService.listTriggers(id, keyword, from, to, page, size);
    }

    @PostMapping("/task-gate-policies")
    public Map<String, Object> createTaskGatePolicy(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.gate.manage", "system.vuln-config.gatePolicy");
        Map<String, Object> saved = taskGatePolicyService.create(body, op.getId());
        opLogService.info(OpLogService.CAT_SYSTEM, "CREATE_GATE_POLICY", "新建任务门禁策略",
                "id=" + saved.get("id") + ", name=" + saved.get("name"), op, request);
        return saved;
    }

    @PutMapping("/task-gate-policies/{id}")
    public Map<String, Object> updateTaskGatePolicy(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                                    HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.gate.manage", "system.vuln-config.gatePolicy");
        Map<String, Object> saved = taskGatePolicyService.update(id, body);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_GATE_POLICY", "更新任务门禁策略",
                "id=" + id + ", name=" + saved.get("name"), op, request);
        return saved;
    }

    @DeleteMapping("/task-gate-policies/{id}")
    public Map<String, Object> deleteTaskGatePolicy(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.gate.manage", "system.vuln-config.gatePolicy");
        taskGatePolicyService.delete(id);
        opLogService.info(OpLogService.CAT_SYSTEM, "DELETE_GATE_POLICY", "删除任务门禁策略",
                "id=" + id, op, request);
        return Map.of("ok", true);
    }

    @GetMapping("/password-policy")
    public Map<String, Object> getPasswordPolicy() {
        return passwordPolicyService.toView();
    }

    @PutMapping("/password-policy")
    public Map<String, Object> updatePasswordPolicy(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.password-policy.edit");
        Map<String, Object> saved = passwordPolicyService.update(body);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_PASSWORD_POLICY", "更新密码策略",
                "minLength=" + saved.get("minLength")
                        + ", idle=" + saved.get("idleTimeoutMinutes")
                        + ", expireDays=" + saved.get("passwordExpireDays"),
                op, request);
        return saved;
    }

    @GetMapping("/stats-refresh")
    public Map<String, Object> getStatsRefresh(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config", "system.vuln-config.statsRefresh");
        return statsRefreshAdminService.view();
    }

    @PutMapping("/stats-refresh")
    public Map<String, Object> updateStatsRefresh(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.vuln-config.statsRefresh");
        Map<String, Object> saved = statsRefreshAdminService.save(
                body.get("postureCron") == null ? "" : String.valueOf(body.get("postureCron")),
                body.get("listCountCron") == null ? "" : String.valueOf(body.get("listCountCron")));
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_STATS_REFRESH", "更新统计刷新",
                "posture " + saved.get("oldPosture") + " -> " + saved.get("postureCron")
                        + "; list " + saved.get("oldList") + " -> " + saved.get("listCountCron"),
                op, request);
        saved.remove("oldPosture");
        saved.remove("oldList");
        saved.remove("postureChanged");
        saved.remove("listChanged");
        return saved;
    }
}
