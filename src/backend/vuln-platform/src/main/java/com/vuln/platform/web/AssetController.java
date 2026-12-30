package com.vuln.platform.web;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.service.AssetVersionService;
import com.vuln.platform.service.DataScopeService;
import com.vuln.platform.service.ExcelImportService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.VptService;
import com.vuln.platform.util.UserLabels;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/assets")
@RequiredArgsConstructor
public class AssetController {

    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAppSystemRepository projectAppSystemRepository;
    private final OrgUnitRepository orgUnitRepository;
    private final SysUserRepository sysUserRepository;
    private final ExcelImportService excelImportService;
    private final AssetVersionService assetVersionService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;
    private final DataScopeService dataScopeService;
    private final OpLogService opLogService;
    private final VptService vptService;

    @GetMapping("/projects")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> projects(HttpServletRequest request) {
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(
                currentUserResolver.resolve(request).getId());
        List<ProjectAsset> list = projectAssetRepository.findAll();
        if (!scope.all()) {
            list = list.stream().filter((p) -> scope.projectIds().contains(p.getId())).toList();
        }
        Map<Long, String> orgNames = orgNameMap();
        Map<Long, String> userNames = userNameMap();
        Map<Long, List<Long>> links = projectAppSystemRepository.findAll().stream()
                .collect(Collectors.groupingBy(ProjectAppSystem::getProjectId,
                        Collectors.mapping(ProjectAppSystem::getAppSystemId, Collectors.toList())));
        return list.stream().map(p -> toProjectView(p, orgNames, userNames, links.getOrDefault(p.getId(), List.of()))).toList();
    }

    @PostMapping("/projects")
    @Transactional
    public Map<String, Object> createProject(@RequestBody ProjectUpsertBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.projects.create");
        require(body.getCode(), "code");
        require(body.getName(), "name");
        if (projectAssetRepository.findByCode(body.getCode().trim()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "project code exists");
        }
        OffsetDateTime now = OffsetDateTime.now();
        ProjectAsset p = new ProjectAsset();
        applyProject(p, body, true);
        p.setCreatedAt(now);
        p.setUpdatedAt(now);
        ProjectAsset saved = projectAssetRepository.save(p);
        replaceProjectSystems(saved.getId(), body.getAppSystemIds());
        return projectView(saved);
    }

    @PutMapping("/projects/{id}")
    @Transactional
    public Map<String, Object> updateProject(@PathVariable Long id, @RequestBody ProjectUpsertBody body,
                                             HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.projects.edit");
        ProjectAsset p = projectAssetRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "project not found"));
        applyProject(p, body, false);
        p.setUpdatedAt(OffsetDateTime.now());
        ProjectAsset saved = projectAssetRepository.save(p);
        if (body.getAppSystemIds() != null) {
            replaceProjectSystems(saved.getId(), body.getAppSystemIds());
        }
        return projectView(saved);
    }

    @GetMapping("/app-systems")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> appSystems(HttpServletRequest request) {
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(
                currentUserResolver.resolve(request).getId());
        List<AppSystem> list = appSystemRepository.findAll();
        if (!scope.all()) {
            list = list.stream().filter((s) -> scope.appSystemIds().contains(s.getId())).toList();
        }
        Map<Long, String> orgNames = orgNameMap();
        Map<Long, String> userNames = userNameMap();
        Map<Long, Long> subCounts = new HashMap<>();
        for (AppSubsystem sub : appSubsystemRepository.findAll()) {
            subCounts.merge(sub.getAppSystemId(), 1L, Long::sum);
        }
        Map<Long, List<Map<String, Object>>> versionsBySystem =
                assetVersionService.systemVersionsBySystemIds(list.stream().map(AppSystem::getId).toList());
        return list.stream().map(s -> {
            Map<String, Object> view = toSystemView(s, orgNames, userNames, subCounts.getOrDefault(s.getId(), 0L));
            AssetVersionService.putLatestFields(view, versionsBySystem.getOrDefault(s.getId(), List.of()));
            return view;
        }).toList();
    }

    @PostMapping("/app-systems")
    @Transactional
    public Map<String, Object> createSystem(@RequestBody SystemUpsertBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.app-systems.create");
        require(body.getCode(), "code");
        require(body.getName(), "name");
        if (appSystemRepository.findByCode(body.getCode().trim()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "app system code exists");
        }
        OffsetDateTime now = OffsetDateTime.now();
        AppSystem s = new AppSystem();
        applySystem(s, body, true);
        s.setCreatedAt(now);
        s.setUpdatedAt(now);
        AppSystem saved = appSystemRepository.save(s);
        ensureInitialSystemVersion(saved.getId(), currentUserResolver.resolve(request).getId());
        return systemView(saved);
    }

    @PutMapping("/app-systems/{id}")
    @Transactional
    public Map<String, Object> updateSystem(@PathVariable Long id, @RequestBody SystemUpsertBody body,
                                            HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.app-systems.edit");
        AppSystem s = appSystemRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "app system not found"));
        Boolean oldFacing = s.getInternetFacing();
        String oldCert = s.getCertLevel();
        applySystem(s, body, false);
        s.setUpdatedAt(OffsetDateTime.now());
        AppSystem saved = appSystemRepository.save(s);
        if (!java.util.Objects.equals(oldFacing, saved.getInternetFacing())
                || !java.util.Objects.equals(oldCert, saved.getCertLevel())) {
            vptService.submitQuietly("SYSTEM", saved.getId());
        }
        return systemView(saved);
    }

    @GetMapping("/app-subsystems")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> appSubsystems(HttpServletRequest request) {
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(
                currentUserResolver.resolve(request).getId());
        List<AppSubsystem> list = appSubsystemRepository.findAll();
        if (!scope.all()) {
            list = list.stream().filter((s) -> scope.appSubsystemIds().contains(s.getId())).toList();
        }
        Map<Long, String> userNames = userNameMap();
        Map<Long, String> orgNames = orgNameMap();
        Map<Long, AppSystem> systems = appSystemRepository.findAll().stream()
                .collect(Collectors.toMap(AppSystem::getId, Function.identity()));
        Map<Long, List<Map<String, Object>>> versionsBySub =
                assetVersionService.subsystemVersionsBySubsystemIds(list.stream().map(AppSubsystem::getId).toList());
        return list.stream().map(sub -> {
            Map<String, Object> view = toSubsystemView(sub, systems, orgNames, userNames);
            AssetVersionService.putLatestFields(view, versionsBySub.getOrDefault(sub.getId(), List.of()));
            return view;
        }).toList();
    }

    @PostMapping("/app-subsystems")
    @Transactional
    public Map<String, Object> createSubsystem(@RequestBody SubsystemUpsertBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.app-subsystems.create");
        require(body.getCode(), "code");
        require(body.getName(), "name");
        if (body.getAppSystemId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "appSystemId required");
        }
        if (!appSystemRepository.existsById(body.getAppSystemId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "app system not found");
        }
        if (appSubsystemRepository.findByCode(body.getCode().trim()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "subsystem code exists");
        }
        OffsetDateTime now = OffsetDateTime.now();
        AppSubsystem sub = new AppSubsystem();
        applySubsystem(sub, body, true);
        sub.setCreatedAt(now);
        sub.setUpdatedAt(now);
        AppSubsystem saved = appSubsystemRepository.save(sub);
        ensureInitialSubsystemVersion(saved.getId(), currentUserResolver.resolve(request).getId());
        return subsystemView(saved);
    }

    @PutMapping("/app-subsystems/{id}")
    @Transactional
    public Map<String, Object> updateSubsystem(@PathVariable Long id, @RequestBody SubsystemUpsertBody body,
                                               HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "asset.app-subsystems.edit");
        AppSubsystem sub = appSubsystemRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "subsystem not found"));
        Boolean oldFacing = sub.getInternetFacing();
        applySubsystem(sub, body, false);
        sub.setUpdatedAt(OffsetDateTime.now());
        AppSubsystem saved = appSubsystemRepository.save(sub);
        if (!java.util.Objects.equals(oldFacing, saved.getInternetFacing())) {
            vptService.submitQuietly("SUBSYSTEM", saved.getId());
        }
        return subsystemView(saved);
    }

    @GetMapping("/app-systems/{id}/versions")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSystemVersions(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "asset.app-systems");
        return assetVersionService.listSystemVersions(id);
    }

    @PostMapping("/app-systems/{id}/versions")
    @Transactional
    public Map<String, Object> createSystemVersion(@PathVariable Long id,
                                                   @RequestBody Map<String, Object> body,
                                                   HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSystemVersionWrite(op, id);
        return assetVersionService.createSystemVersion(id, body, op.getId());
    }

    @PutMapping("/app-systems/{id}/versions/{versionId}")
    @Transactional
    public Map<String, Object> updateSystemVersion(@PathVariable Long id,
                                                   @PathVariable Long versionId,
                                                   @RequestBody Map<String, Object> body,
                                                   HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSystemVersionWrite(op, id);
        return assetVersionService.updateSystemVersion(id, versionId, body);
    }

    @DeleteMapping("/app-systems/{id}/versions/{versionId}")
    @Transactional
    public void deleteSystemVersion(@PathVariable Long id,
                                    @PathVariable Long versionId,
                                    HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSystemVersionWrite(op, id);
        assetVersionService.deleteSystemVersion(id, versionId);
    }

    @PostMapping("/app-systems/{id}/versions/{versionId}/set-latest")
    @Transactional
    public Map<String, Object> setSystemLatest(@PathVariable Long id,
                                               @PathVariable Long versionId,
                                               HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSystemVersionWrite(op, id);
        return assetVersionService.setSystemLatest(id, versionId);
    }

    @GetMapping("/app-subsystems/{id}/versions")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSubsystemVersions(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "asset.app-subsystems");
        return assetVersionService.listSubsystemVersions(id);
    }

    @PostMapping("/app-subsystems/{id}/versions")
    @Transactional
    public Map<String, Object> createSubsystemVersion(@PathVariable Long id,
                                                      @RequestBody Map<String, Object> body,
                                                      HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSubsystemVersionWrite(op, id);
        return assetVersionService.createSubsystemVersion(id, body, op.getId());
    }

    @PutMapping("/app-subsystems/{id}/versions/{versionId}")
    @Transactional
    public Map<String, Object> updateSubsystemVersion(@PathVariable Long id,
                                                      @PathVariable Long versionId,
                                                      @RequestBody Map<String, Object> body,
                                                      HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSubsystemVersionWrite(op, id);
        return assetVersionService.updateSubsystemVersion(id, versionId, body);
    }

    @DeleteMapping("/app-subsystems/{id}/versions/{versionId}")
    @Transactional
    public void deleteSubsystemVersion(@PathVariable Long id,
                                       @PathVariable Long versionId,
                                       HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSubsystemVersionWrite(op, id);
        assetVersionService.deleteSubsystemVersion(id, versionId);
    }

    @PostMapping("/app-subsystems/{id}/versions/{versionId}/set-latest")
    @Transactional
    public Map<String, Object> setSubsystemLatest(@PathVariable Long id,
                                                  @PathVariable Long versionId,
                                                  HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        requireSubsystemVersionWrite(op, id);
        return assetVersionService.setSubsystemLatest(id, versionId);
    }

    @GetMapping("/projects/import-template")
    public ResponseEntity<byte[]> projectImportTemplate() {
        return xlsx(excelImportService.buildProjectTemplate(), "project-import-template.xlsx");
    }

    @PostMapping(value = "/projects/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importProjects(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "asset.projects.import");
        ExcelImportService.ImportResult result = excelImportService.importProjects(file);
        opLogService.info(OpLogService.CAT_ASSET, "IMPORT_PROJECT", "导入项目资产",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                op, request);
        return importResultMap(result);
    }

    @GetMapping("/app-systems/import-template")
    public ResponseEntity<byte[]> appSystemImportTemplate() {
        return xlsx(excelImportService.buildAppSystemTemplate(), "app-system-import-template.xlsx");
    }

    @PostMapping(value = "/app-systems/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importAppSystems(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "asset.app-systems.import");
        ExcelImportService.ImportResult result = excelImportService.importAppSystems(file);
        opLogService.info(OpLogService.CAT_ASSET, "IMPORT_APP_SYSTEM", "导入应用系统",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                op, request);
        return importResultMap(result);
    }

    @GetMapping("/app-subsystems/import-template")
    public ResponseEntity<byte[]> appSubsystemImportTemplate() {
        return xlsx(excelImportService.buildAppSubsystemTemplate(), "app-subsystem-import-template.xlsx");
    }

    @PostMapping(value = "/app-subsystems/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> importAppSubsystems(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "asset.app-subsystems.import");
        ExcelImportService.ImportResult result = excelImportService.importAppSubsystems(file);
        opLogService.info(OpLogService.CAT_ASSET, "IMPORT_APP_SUBSYSTEM", "导入系统模块",
                "success=" + result.success() + ", skipped=" + result.skipped() + ", failed=" + result.failed(),
                op, request);
        return importResultMap(result);
    }

    private static ResponseEntity<byte[]> xlsx(byte[] bytes, String filename) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.parseMediaType(
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(bytes);
    }

    private static Map<String, Object> importResultMap(ExcelImportService.ImportResult result) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("success", result.success());
        m.put("skipped", result.skipped());
        m.put("failed", result.failed());
        m.put("errors", result.errors());
        return m;
    }

    private void applyProject(ProjectAsset p, ProjectUpsertBody body, boolean creating) {
        if (creating) {
            p.setCode(body.getCode().trim());
            p.setStatus(body.getStatus() == null || body.getStatus().isBlank() ? "进行中" : body.getStatus().trim());
        } else if (body.getStatus() != null) {
            p.setStatus(blankToNull(body.getStatus()));
        }
        if (body.getName() != null && !body.getName().isBlank()) {
            p.setName(body.getName().trim());
        }
        if (body.getCategory() != null) p.setCategory(blankToNull(body.getCategory()));
        if (body.getPhase() != null) p.setPhase(blankToNull(body.getPhase()));
        if (body.getBuildMethod() != null) p.setBuildMethod(blankToNull(body.getBuildMethod()));
        p.setStartDate(body.getStartDate());
        p.setEndDate(body.getEndDate());
        if (body.getDescription() != null) p.setDescription(blankToNull(body.getDescription()));
        // Frontend always submits full form (including null FKs to clear)
        p.setOwnerDeptId(body.getOwnerDeptId());
        p.setPmUserId(body.getPmUserId());
        p.setTechManagerUserId(body.getTechManagerUserId());
        p.setBizManagerUserId(body.getBizManagerUserId());
        if (p.getStartDate() != null && p.getEndDate() != null && p.getEndDate().isBefore(p.getStartDate())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "结束时间不能早于开始时间");
        }
    }

    private void applySystem(AppSystem s, SystemUpsertBody body, boolean creating) {
        if (creating) {
            s.setCode(body.getCode().trim());
            s.setStatus(body.getStatus() == null || body.getStatus().isBlank() ? "活跃" : body.getStatus().trim());
        } else if (body.getStatus() != null) {
            s.setStatus(blankToNull(body.getStatus()));
        }
        if (body.getName() != null && !body.getName().isBlank()) {
            s.setName(body.getName().trim());
        }
        if (body.getSystemType() != null) s.setSystemType(blankToNull(body.getSystemType()));
        if (body.getDescription() != null) s.setDescription(blankToNull(body.getDescription()));
        Long bizDeptId = body.getBizDeptId() != null ? body.getBizDeptId() : body.getDeptId();
        s.setBizDeptId(bizDeptId);
        s.setDeptId(bizDeptId);
        s.setDevDeptId(body.getDevDeptId());
        s.setOwnerUserId(body.getOwnerUserId());
        s.setCertLevel(body.getCertLevel() == null ? null : blankToNull(body.getCertLevel()));
        s.setInternetFacing(body.getInternetFacing());
    }

    private void applySubsystem(AppSubsystem sub, SubsystemUpsertBody body, boolean creating) {
        if (creating) {
            sub.setCode(body.getCode().trim());
            sub.setStatus(body.getStatus() == null || body.getStatus().isBlank() ? "活跃" : body.getStatus().trim());
        } else if (body.getStatus() != null) {
            sub.setStatus(blankToNull(body.getStatus()));
        }
        if (body.getName() != null && !body.getName().isBlank()) {
            sub.setName(body.getName().trim());
        }
        if (body.getAppSystemId() != null) {
            if (!appSystemRepository.existsById(body.getAppSystemId())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "app system not found");
            }
            sub.setAppSystemId(body.getAppSystemId());
        }
        if (body.getSubsystemType() != null) sub.setSubsystemType(blankToNull(body.getSubsystemType()));
        sub.setInternetFacing(body.getInternetFacing());
        sub.setOwnerUserId(body.getOwnerUserId());
        if (body.getAliasNames() != null) sub.setAliasNames(blankToNull(body.getAliasNames()));
        Long bizDeptId = body.getBizDeptId() != null ? body.getBizDeptId() : body.getDeptId();
        Long devDeptId = body.getDevDeptId();
        if (creating && bizDeptId == null && devDeptId == null && sub.getAppSystemId() != null) {
            AppSystem parent = appSystemRepository.findById(sub.getAppSystemId()).orElse(null);
            if (parent != null) {
                bizDeptId = parent.getBizDeptId() != null ? parent.getBizDeptId() : parent.getDeptId();
                devDeptId = parent.getDevDeptId() != null ? parent.getDevDeptId() : parent.getDeptId();
            }
        }
        sub.setBizDeptId(bizDeptId);
        sub.setDevDeptId(devDeptId);
    }

    private void replaceProjectSystems(Long projectId, List<Long> appSystemIds) {
        projectAppSystemRepository.deleteByProjectId(projectId);
        if (appSystemIds == null || appSystemIds.isEmpty()) {
            return;
        }
        for (Long sysId : appSystemIds) {
            if (sysId == null) continue;
            if (!appSystemRepository.existsById(sysId)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "app system not found: " + sysId);
            }
            ProjectAppSystem link = new ProjectAppSystem();
            link.setProjectId(projectId);
            link.setAppSystemId(sysId);
            projectAppSystemRepository.save(link);
        }
    }

    private Map<String, Object> projectView(ProjectAsset p) {
        List<Long> ids = projectAppSystemRepository.findByProjectId(p.getId()).stream()
                .map(ProjectAppSystem::getAppSystemId).toList();
        return toProjectView(p, orgNameMap(), userNameMap(), ids);
    }

    private Map<String, Object> systemView(AppSystem s) {
        Map<String, Object> view = toSystemView(s, orgNameMap(), userNameMap(), appSubsystemRepository.countByAppSystemId(s.getId()));
        AssetVersionService.putLatestFields(view, assetVersionService.listSystemVersions(s.getId()));
        return view;
    }

    private Map<String, Object> subsystemView(AppSubsystem sub) {
        Map<Long, AppSystem> systems = new HashMap<>();
        appSystemRepository.findById(sub.getAppSystemId()).ifPresent(sys -> systems.put(sys.getId(), sys));
        Map<String, Object> view = toSubsystemView(sub, systems, orgNameMap(), userNameMap());
        AssetVersionService.putLatestFields(view, assetVersionService.listSubsystemVersions(sub.getId()));
        return view;
    }

    private void requireSystemVersionWrite(SysUser op, Long systemId) {
        menuPermissionService.requireAny(op, "asset.app-systems");
        AppSystem sys = appSystemRepository.findById(systemId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "system not found"));
        requireOwnerOrAdmin(op, sys.getOwnerUserId(), "仅该应用系统负责人或管理员可维护版本");
    }

    private void requireSubsystemVersionWrite(SysUser op, Long subsystemId) {
        menuPermissionService.requireAny(op, "asset.app-subsystems");
        AppSubsystem sub = appSubsystemRepository.findById(subsystemId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "subsystem not found"));
        Long ownerId = sub.getOwnerUserId();
        if (ownerId == null && sub.getAppSystemId() != null) {
            ownerId = appSystemRepository.findById(sub.getAppSystemId())
                    .map(AppSystem::getOwnerUserId)
                    .orElse(null);
        }
        Long systemOwnerId = sub.getAppSystemId() == null ? null
                : appSystemRepository.findById(sub.getAppSystemId()).map(AppSystem::getOwnerUserId).orElse(null);
        if (menuPermissionService.isPlatformAdmin(op.getId())) {
            return;
        }
        Long uid = op.getId();
        if (uid != null && (uid.equals(ownerId) || uid.equals(systemOwnerId))) {
            return;
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "仅该系统模块负责人、所属系统负责人或管理员可维护版本");
    }

    private void requireOwnerOrAdmin(SysUser op, Long ownerUserId, String message) {
        if (menuPermissionService.isPlatformAdmin(op.getId())) {
            return;
        }
        if (op.getId() != null && op.getId().equals(ownerUserId)) {
            return;
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, message);
    }

    private void ensureInitialSystemVersion(Long systemId, Long createdBy) {
        if (assetVersionService.listSystemVersions(systemId).isEmpty()) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("version", "1.0.0");
            body.put("remark", "初始版本");
            body.put("setLatest", true);
            assetVersionService.createSystemVersion(systemId, body, createdBy);
        }
    }

    private void ensureInitialSubsystemVersion(Long subsystemId, Long createdBy) {
        if (assetVersionService.listSubsystemVersions(subsystemId).isEmpty()) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("version", "1.0.0");
            body.put("remark", "初始版本");
            body.put("setLatest", true);
            assetVersionService.createSubsystemVersion(subsystemId, body, createdBy);
        }
    }

    private static Map<String, Object> toProjectView(
            ProjectAsset p, Map<Long, String> orgNames, Map<Long, String> userNames, List<Long> appSystemIds) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId());
        m.put("code", p.getCode());
        m.put("name", p.getName());
        m.put("category", p.getCategory());
        m.put("status", p.getStatus());
        m.put("phase", p.getPhase());
        m.put("buildMethod", p.getBuildMethod());
        m.put("startDate", p.getStartDate());
        m.put("endDate", p.getEndDate());
        m.put("description", p.getDescription());
        m.put("ownerDeptId", p.getOwnerDeptId());
        m.put("ownerDeptName", nameOf(orgNames, p.getOwnerDeptId()));
        m.put("pmUserId", p.getPmUserId());
        m.put("pmName", nameOf(userNames, p.getPmUserId()));
        m.put("techManagerUserId", p.getTechManagerUserId());
        m.put("techManagerName", nameOf(userNames, p.getTechManagerUserId()));
        m.put("bizManagerUserId", p.getBizManagerUserId());
        m.put("bizManagerName", nameOf(userNames, p.getBizManagerUserId()));
        m.put("appSystemIds", appSystemIds);
        m.put("createdAt", p.getCreatedAt());
        m.put("updatedAt", p.getUpdatedAt());
        return m;
    }

    private static Map<String, Object> toSystemView(
            AppSystem s, Map<Long, String> orgNames, Map<Long, String> userNames, long subsystemCount) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId());
        m.put("code", s.getCode());
        m.put("name", s.getName());
        m.put("status", s.getStatus());
        m.put("systemType", s.getSystemType());
        m.put("description", s.getDescription());
        Long bizDeptId = s.getBizDeptId() != null ? s.getBizDeptId() : s.getDeptId();
        m.put("bizDeptId", bizDeptId);
        m.put("bizDeptName", nameOf(orgNames, bizDeptId));
        m.put("devDeptId", s.getDevDeptId());
        m.put("devDeptName", nameOf(orgNames, s.getDevDeptId()));
        m.put("deptId", bizDeptId);
        m.put("deptName", nameOf(orgNames, bizDeptId));
        m.put("ownerUserId", s.getOwnerUserId());
        m.put("ownerName", nameOf(userNames, s.getOwnerUserId()));
        m.put("certLevel", s.getCertLevel());
        m.put("internetFacing", s.getInternetFacing());
        m.put("subsystemCount", subsystemCount);
        m.put("createdAt", s.getCreatedAt());
        m.put("updatedAt", s.getUpdatedAt());
        return m;
    }

    private static Map<String, Object> toSubsystemView(
            AppSubsystem sub, Map<Long, AppSystem> systems, Map<Long, String> orgNames, Map<Long, String> userNames) {
        AppSystem parent = systems.get(sub.getAppSystemId());
        Long bizDeptId = sub.getBizDeptId();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", sub.getId());
        m.put("code", sub.getCode());
        m.put("name", sub.getName());
        m.put("appSystemId", sub.getAppSystemId());
        m.put("appSystemName", parent == null ? null : parent.getName());
        m.put("appSystemCode", parent == null ? null : parent.getCode());
        m.put("bizDeptId", bizDeptId);
        m.put("bizDeptName", nameOf(orgNames, bizDeptId));
        m.put("devDeptId", sub.getDevDeptId());
        m.put("devDeptName", nameOf(orgNames, sub.getDevDeptId()));
        m.put("deptId", bizDeptId);
        m.put("deptName", nameOf(orgNames, bizDeptId));
        m.put("subsystemType", sub.getSubsystemType());
        m.put("status", sub.getStatus());
        m.put("ownerUserId", sub.getOwnerUserId());
        m.put("ownerName", nameOf(userNames, sub.getOwnerUserId()));
        m.put("aliasNames", sub.getAliasNames());
        m.put("internetFacing", sub.getInternetFacing());
        m.put("parentInternetFacing", parent == null ? null : parent.getInternetFacing());
        m.put("createdAt", sub.getCreatedAt());
        m.put("updatedAt", sub.getUpdatedAt());
        return m;
    }

    private Map<Long, String> orgNameMap() {
        return orgUnitRepository.findAll().stream()
                .collect(Collectors.toMap(OrgUnit::getId, OrgUnit::getName, (a, b) -> a));
    }

    private Map<Long, String> userNameMap() {
        return sysUserRepository.findAll().stream()
                .collect(Collectors.toMap(SysUser::getId, UserLabels::format, (a, b) -> a));
    }

    private static String nameOf(Map<Long, String> map, Long id) {
        return id == null ? null : map.get(id);
    }

    private static void require(String v, String field) {
        if (v == null || v.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " required");
        }
    }

    private static String blankToNull(String v) {
        if (v == null) return null;
        String t = v.trim();
        return t.isEmpty() ? null : t;
    }

    @Getter
    @Setter
    public static class ProjectUpsertBody {
        private String code;
        private String name;
        private String category;
        private String status;
        private String phase;
        private String buildMethod;
        private LocalDate startDate;
        private LocalDate endDate;
        private String description;
        private Long ownerDeptId;
        private Long pmUserId;
        private Long techManagerUserId;
        private Long bizManagerUserId;
        private List<Long> appSystemIds;
    }

    @Getter
    @Setter
    public static class SystemUpsertBody {
        private String code;
        private String name;
        private String status;
        private String systemType;
        private String description;
        private Long deptId;
        private Long bizDeptId;
        private Long devDeptId;
        private Long ownerUserId;
        private String certLevel;
        private Boolean internetFacing;
    }

    @Getter
    @Setter
    public static class SubsystemUpsertBody {
        private String code;
        private String name;
        private Long appSystemId;
        private String subsystemType;
        private String status;
        private Long ownerUserId;
        private String aliasNames;
        private Long deptId;
        private Long bizDeptId;
        private Long devDeptId;
        private Boolean internetFacing;
    }
}
