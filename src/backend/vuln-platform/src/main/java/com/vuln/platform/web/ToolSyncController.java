package com.vuln.platform.web;

import com.vuln.platform.service.DataScopeService;
import com.vuln.platform.service.DiscoverySyncService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.ScannerPackageService;
import com.vuln.platform.service.SonarScanOrchestrator;
import com.vuln.platform.service.ToolInstanceService;
import com.vuln.platform.web.dto.SyncPreviewResponseDto;
import com.vuln.platform.web.dto.SyncPullRequestDto;
import com.vuln.platform.web.dto.SyncPullResponseDto;
import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.ToolType;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.ToolTypeRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class ToolSyncController {

    private final ToolTypeRepository toolTypeRepository;
    private final SourceTypeRepository sourceTypeRepository;
    private final DiscoverySyncService discoverySyncService;
    private final SonarScanOrchestrator sonarScanOrchestrator;
    private final ToolInstanceService toolInstanceService;
    private final ScannerPackageService scannerPackageService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;
    private final DataScopeService dataScopeService;

    @GetMapping("/tool-types")
    public List<ToolType> toolTypes() {
        return toolTypeRepository.findAll().stream()
                .filter(ToolInstanceService::isCatalogType)
                .toList();
    }

    @GetMapping("/source-types")
    public List<SourceType> sourceTypes() {
        return sourceTypeRepository.findByEnabledTrueOrderBySortOrderAscIdAsc();
    }

    @GetMapping("/tool-instances")
    public List<Map<String, Object>> toolInstances() {
        return toolInstanceService.listViews();
    }

    @GetMapping("/tool-instances/{id}")
    public Map<String, Object> toolInstance(@PathVariable Long id) {
        return toolInstanceService.getView(id);
    }

    @PostMapping("/tool-instances")
    public Map<String, Object> createToolInstance(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.sync.run");
        return toolInstanceService.create(body);
    }

    @PutMapping("/tool-instances/{id}")
    public Map<String, Object> updateToolInstance(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                                  HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.sync.run");
        return toolInstanceService.update(id, body);
    }

    @DeleteMapping("/tool-instances/{id}")
    public Map<String, Object> disableToolInstance(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit");
        toolInstanceService.delete(id);
        return Map.of("ok", true);
    }

    @PostMapping("/tool-instances/{id}/test-connection")
    public Map<String, Object> testConnection(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.test", "discovery.sync.run");
        return toolInstanceService.testConnection(id);
    }

    @GetMapping("/tool-instances/{id}/remote-projects")
    public List<Map<String, Object>> remoteProjects(@PathVariable Long id,
                                                    @RequestParam(required = false) String q,
                                                    HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        return toolInstanceService.listRemoteProjects(id, q);
    }

    @PostMapping("/tool-instances/remote-projects")
    public List<Map<String, Object>> remoteProjectsDraft(@RequestBody Map<String, Object> body,
                                                         HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        return toolInstanceService.listRemoteProjectsDraft(body);
    }

    @GetMapping("/tool-instances/{id}/capabilities")
    public List<?> instanceCapabilities(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        return toolInstanceService.listCapabilities(id);
    }

    @GetMapping("/tool-types/{id}/capabilities")
    public List<?> toolTypeCapabilities(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        return toolInstanceService.listCapabilitiesByToolType(id);
    }

    @PostMapping("/tool-instances/{id}/create-remote-project")
    public Map<String, Object> createRemoteProject(@PathVariable Long id,
                                                   @RequestBody Map<String, Object> body,
                                                   HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.sync.run");
        return toolInstanceService.createRemoteProject(id, body);
    }

    /** 平台内置 Sonar Scanner 客户端（集成配置，全局一份） */
    @GetMapping("/integration/sonar-scanner")
    public Map<String, Object> sonarScannerInfo(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        return scannerPackageService.info();
    }

    @PostMapping(value = "/integration/sonar-scanner", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> uploadSonarScanner(@RequestParam("file") MultipartFile file,
                                                  @RequestParam(required = false) String version,
                                                  @RequestParam(required = false) String notes,
                                                  HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit");
        return scannerPackageService.upload(file, version, notes);
    }

    @PutMapping("/integration/sonar-scanner/meta")
    public Map<String, Object> updateSonarScannerMeta(@RequestBody Map<String, Object> body,
                                                      HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit");
        String version = body.get("version") == null ? null : String.valueOf(body.get("version"));
        String notes = body.get("notes") == null ? null : String.valueOf(body.get("notes"));
        return scannerPackageService.updateMeta(version, notes);
    }

    @DeleteMapping("/integration/sonar-scanner")
    public Map<String, Object> deleteSonarScanner(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit");
        scannerPackageService.delete();
        return Map.of("ok", true);
    }

    @GetMapping("/integration/sonar-scanner/download")
    public ResponseEntity<Resource> downloadSonarScanner(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "discovery.tools.edit", "discovery.tools.test", "discovery.sync.run");
        Resource resource = scannerPackageService.loadResource();
        String fileName = scannerPackageService.downloadFileName();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }

    @PostMapping("/sync/pull")
    public SyncPullResponseDto pull(@Valid @RequestBody SyncPullRequestDto request, HttpServletRequest http) {
        SysUser op = currentUserResolver.resolve(http);
        menuPermissionService.requireAny(op, "discovery.sync.run", "discovery.tasks.sync");
        dataScopeService.requireAssetsAssignable(op.getId(),
                request.getDefaultProjectAssetId(), request.getDefaultAppSystemId(), request.getDefaultAppSubsystemId());
        if (request.getToolInstanceCode() == null || request.getToolInstanceCode().isBlank()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "toolInstanceCode required");
        }
        if (SonarScanOrchestrator.hasRepositoryUrl(request)) {
            return sonarScanOrchestrator.enqueue(request, op.getId());
        }
        return discoverySyncService.sync(request, op.getId());
    }

    @PostMapping(value = "/sync/dependency-track/bom", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public SyncPullResponseDto uploadDependencyTrackBom(@RequestParam("file") MultipartFile file,
                                                        @RequestParam("toolInstanceCode") String toolInstanceCode,
                                                        @RequestParam(required = false) String taskName,
                                                        @RequestParam(required = false) Long defaultProjectAssetId,
                                                        @RequestParam(required = false) Long defaultAppSystemId,
                                                        @RequestParam(required = false) Long defaultAppSubsystemId,
                                                        @RequestParam(required = false) Long defaultAppSystemVersionId,
                                                        @RequestParam(required = false) Long defaultAppSubsystemVersionId,
                                                        @RequestParam(required = false) Long scanTaskId,
                                                        HttpServletRequest http) throws Exception {
        SysUser op = currentUserResolver.resolve(http);
        menuPermissionService.requireAny(op, "discovery.sync.run", "discovery.tasks.sync");
        dataScopeService.requireAssetsAssignable(op.getId(),
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId);
        if (toolInstanceCode == null || toolInstanceCode.isBlank()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "toolInstanceCode required");
        }
        SyncPullRequestDto request = new SyncPullRequestDto();
        request.setToolInstanceCode(toolInstanceCode);
        request.setTaskName(taskName);
        request.setDefaultProjectAssetId(defaultProjectAssetId);
        request.setDefaultAppSystemId(defaultAppSystemId);
        request.setDefaultAppSubsystemId(defaultAppSubsystemId);
        request.setDefaultAppSystemVersionId(defaultAppSystemVersionId);
        request.setDefaultAppSubsystemVersionId(defaultAppSubsystemVersionId);
        return discoverySyncService.syncWithBom(request, file.getBytes(), file.getOriginalFilename(),
                op.getId(), scanTaskId);
    }

    @PostMapping("/sync/test-repo")
    public Map<String, Object> testRepo(@Valid @RequestBody SyncPullRequestDto request, HttpServletRequest http) {
        SysUser op = currentUserResolver.resolve(http);
        menuPermissionService.requireAny(op, "discovery.sync.run", "discovery.tools.test", "discovery.tasks.sync");
        if (request.getToolInstanceCode() == null || request.getToolInstanceCode().isBlank()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "toolInstanceCode required");
        }
        return sonarScanOrchestrator.testRepoConnectivity(request);
    }

    @PostMapping("/sync/preview")
    public SyncPreviewResponseDto preview(@Valid @RequestBody SyncPullRequestDto request,
                                          @RequestParam(defaultValue = "10") int limit,
                                          HttpServletRequest http) {
        SysUser op = currentUserResolver.resolve(http);
        menuPermissionService.requireAny(op, "discovery.sync.run", "discovery.tools.edit", "discovery.tools.test");
        if (request.getToolInstanceCode() == null || request.getToolInstanceCode().isBlank()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "toolInstanceCode required");
        }
        return discoverySyncService.preview(request, limit);
    }

    @PostMapping(value = "/sync/import-file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public SyncPullResponseDto importFile(@RequestParam("file") MultipartFile file,
                                          @RequestParam("toolInstanceCode") String toolInstanceCode,
                                          @RequestParam(required = false) String taskName,
                                          @RequestParam(required = false) Long defaultProjectAssetId,
                                          @RequestParam(required = false) Long defaultAppSystemId,
                                          @RequestParam(required = false) Long defaultAppSubsystemId,
                                          @RequestParam(required = false) Long defaultAppSystemVersionId,
                                          @RequestParam(required = false) Long defaultAppSubsystemVersionId,
                                          HttpServletRequest http) throws Exception {
        SysUser op = currentUserResolver.resolve(http);
        menuPermissionService.requireAny(op, "discovery.sync.run", "discovery.tools.import");
        dataScopeService.requireAssetsAssignable(op.getId(),
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId);
        String name = file.getOriginalFilename() == null ? "" : file.getOriginalFilename().toLowerCase(Locale.ROOT);
        String hint = name.endsWith(".sarif") || name.endsWith(".sarif.json") ? "sarif" : name;
        return discoverySyncService.importFile(toolInstanceCode, file.getBytes(), hint, taskName,
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                defaultAppSystemVersionId, defaultAppSubsystemVersionId, op.getId());
    }

    @PostMapping(value = "/open/webhook/{toolInstanceCode}", consumes = MediaType.APPLICATION_JSON_VALUE)
    public SyncPullResponseDto webhook(@PathVariable String toolInstanceCode,
                                       @RequestBody byte[] body,
                                       HttpServletRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        Enumeration<String> names = request.getHeaderNames();
        while (names != null && names.hasMoreElements()) {
            String n = names.nextElement();
            headers.put(n, request.getHeader(n));
        }
        Long projectId = parseLongHeader(request.getHeader("X-Default-Project-Id"));
        Long systemId = parseLongHeader(request.getHeader("X-Default-App-System-Id"));
        Long subsystemId = parseLongHeader(request.getHeader("X-Default-App-Subsystem-Id"));
        return discoverySyncService.ingestWebhook(toolInstanceCode, headers, body, projectId, systemId, subsystemId);
    }

    private static Long parseLongHeader(String v) {
        if (v == null || v.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(v.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
