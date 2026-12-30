package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.OrgUnit;
import com.vuln.platform.domain.ProjectAppSystem;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.RoleDataScope;
import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.ToolInstance;
import com.vuln.platform.domain.ToolType;
import com.vuln.platform.domain.UserRole;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.OrgUnitRepository;
import com.vuln.platform.repository.ProjectAppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.RoleDataScopeRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.repository.ToolInstanceRepository;
import com.vuln.platform.repository.ToolTypeRepository;
import com.vuln.platform.repository.UserRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class DataScopeService {

    private final UserRoleRepository userRoleRepository;
    private final RoleDataScopeRepository roleDataScopeRepository;
    private final OrgUnitRepository orgUnitRepository;
    private final SysUserRepository sysUserRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final AppSystemRepository appSystemRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final ProjectAppSystemRepository projectAppSystemRepository;
    private final ToolInstanceRepository toolInstanceRepository;
    private final ToolTypeRepository toolTypeRepository;

    public record EffectiveScope(
            boolean all,
            Set<Long> projectIds,
            Set<Long> appSystemIds,
            Set<Long> appSubsystemIds,
            Set<Long> orgUnitIds,
            Set<Long> sourceTypeIds
    ) {
        public static EffectiveScope allAccess() {
            return new EffectiveScope(true, Set.of(), Set.of(), Set.of(), Set.of(), Set.of());
        }

        public static EffectiveScope none() {
            return new EffectiveScope(false, Set.of(), Set.of(), Set.of(), Set.of(), Set.of());
        }

        /** Empty sourceTypeIds means no tool-type restriction. */
        public boolean sourceTypeAllowed(Long sourceTypeId) {
            if (all || sourceTypeIds == null || sourceTypeIds.isEmpty()) {
                return true;
            }
            return sourceTypeId != null && sourceTypeIds.contains(sourceTypeId);
        }
    }

    public EffectiveScope resolveForUser(Long userId) {
        List<UserRole> links = userRoleRepository.findByUserId(userId);
        if (links.isEmpty()) {
            return EffectiveScope.none();
        }
        Set<Long> roleIds = links.stream().map(UserRole::getRoleId).collect(Collectors.toSet());
        List<RoleDataScope> scopes = roleDataScopeRepository.findByRoleIdIn(roleIds);
        if (scopes.stream().anyMatch(s -> "ALL".equalsIgnoreCase(s.getScopeType()))) {
            return EffectiveScope.allAccess();
        }

        Set<Long> projects = new HashSet<>();
        Set<Long> systems = new HashSet<>();
        Set<Long> subsystems = new HashSet<>();
        Set<Long> orgExact = new HashSet<>();
        Set<Long> orgTreeRoots = new HashSet<>();
        Set<Long> sourceTypes = new HashSet<>();
        boolean selfExact = false;
        boolean selfTree = false;

        for (RoleDataScope scope : scopes) {
            String type = scope.getScopeType() == null ? "" : scope.getScopeType().toUpperCase();
            Long scopeId = scope.getScopeId();
            switch (type) {
                case "PROJECT" -> {
                    if (scopeId != null) projects.add(scopeId);
                }
                case "APP_SYSTEM" -> {
                    if (scopeId != null) systems.add(scopeId);
                }
                case "APP_SUBSYSTEM" -> {
                    if (scopeId != null) subsystems.add(scopeId);
                }
                case "ORG_UNIT" -> {
                    if (scopeId != null) orgExact.add(scopeId);
                }
                case "ORG_UNIT_TREE" -> {
                    if (scopeId != null) orgTreeRoots.add(scopeId);
                }
                case "ORG_SELF" -> selfExact = true;
                case "ORG_SELF_TREE" -> selfTree = true;
                case "SOURCE_TYPE" -> {
                    if (scopeId != null) sourceTypes.add(scopeId);
                }
                default -> {
                }
            }
        }

        if (selfExact || selfTree) {
            Long myOrg = sysUserRepository.findById(userId).map(SysUser::getOrgUnitId).orElse(null);
            if (myOrg != null) {
                if (selfExact) {
                    orgExact.add(myOrg);
                }
                if (selfTree) {
                    orgTreeRoots.add(myOrg);
                }
            }
        }

        // 有应用系统权限时，自动覆盖其下全部系统模块
        subsystems.addAll(expandSubsystemsUnderSystems(systems));

        Set<Long> orgUnits = new HashSet<>(orgExact);
        orgUnits.addAll(expandOrgUnits(orgTreeRoots));
        expandAssetsCoveredByOrg(projects, systems, subsystems, orgUnits);
        return new EffectiveScope(false, projects, systems, subsystems, orgUnits, sourceTypes);
    }

    /**
     * 组织范围内的系统/模块及其所属项目一并纳入，避免只能看到系统、项目下拉为空。
     */
    private void expandAssetsCoveredByOrg(Set<Long> projects, Set<Long> systems, Set<Long> subsystems, Set<Long> orgUnits) {
        if (orgUnits.isEmpty() && systems.isEmpty() && subsystems.isEmpty()) {
            return;
        }
        if (!orgUnits.isEmpty()) {
            for (AppSystem s : appSystemRepository.findAll()) {
                Long dept = firstNonNull(s.getDevDeptId(), s.getBizDeptId(), s.getDeptId());
                if (dept != null && orgUnits.contains(dept) && s.getId() != null) {
                    systems.add(s.getId());
                }
            }
            for (AppSubsystem sub : appSubsystemRepository.findAll()) {
                Long dept = firstNonNull(sub.getDevDeptId(), sub.getBizDeptId());
                if (dept != null && orgUnits.contains(dept) && sub.getId() != null) {
                    subsystems.add(sub.getId());
                    if (sub.getAppSystemId() != null) {
                        systems.add(sub.getAppSystemId());
                    }
                }
            }
            for (ProjectAsset p : projectAssetRepository.findAll()) {
                if (p.getOwnerDeptId() != null && orgUnits.contains(p.getOwnerDeptId()) && p.getId() != null) {
                    projects.add(p.getId());
                }
            }
        }
        subsystems.addAll(expandSubsystemsUnderSystems(systems));
        for (ProjectAppSystem link : projectAppSystemRepository.findAll()) {
            if (link.getAppSystemId() != null && systems.contains(link.getAppSystemId())
                    && link.getProjectId() != null) {
                projects.add(link.getProjectId());
            }
        }
    }

    private static Long firstNonNull(Long... vals) {
        if (vals == null) {
            return null;
        }
        for (Long v : vals) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    public boolean isVisible(Vulnerability vuln, EffectiveScope scope) {
        if (scope.all()) {
            return true;
        }
        if (!scope.sourceTypeAllowed(vuln.getSourceTypeId())) {
            return false;
        }
        if (vuln.getProjectAssetId() != null && scope.projectIds().contains(vuln.getProjectAssetId())) {
            return true;
        }
        if (vuln.getAppSystemId() != null && scope.appSystemIds().contains(vuln.getAppSystemId())) {
            return true;
        }
        if (vuln.getAppSubsystemId() != null && scope.appSubsystemIds().contains(vuln.getAppSubsystemId())) {
            return true;
        }
        return vuln.getOrgUnitId() != null && scope.orgUnitIds().contains(vuln.getOrgUnitId());
    }

    /**
     * Scan-task visibility: ALL; or self-created; else source-type (AND)
     * plus project / system / subsystem / 开发部门 org (OR).
     */
    public boolean isScanTaskVisible(ScanTask task, EffectiveScope scope, Long userId) {
        if (task == null) {
            return false;
        }
        if (scope.all()) {
            return true;
        }
        if (userId != null && userId.equals(task.getCreatedBy())) {
            return true;
        }
        if (!toolInstanceSourceAllowed(task.getToolInstanceId(), scope)) {
            return false;
        }
        return assetsInScope(scope, task.getProjectAssetId(), task.getAppSystemId(), task.getAppSubsystemId());
    }

    public void requireScanTaskVisible(ScanTask task, Long userId) {
        EffectiveScope scope = resolveForUser(userId);
        if (!isScanTaskVisible(task, scope, userId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found");
        }
    }

    public void requireAssetsAssignable(Long userId, Long projectId, Long systemId, Long subsystemId) {
        if (projectId == null && systemId == null && subsystemId == null) {
            return;
        }
        EffectiveScope scope = resolveForUser(userId);
        if (scope.all()) {
            return;
        }
        if (!assetsInScope(scope, projectId, systemId, subsystemId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "无权对该项目或应用系统发起/操作检测任务");
        }
    }

    public boolean assetsInScope(EffectiveScope scope, Long projectId, Long systemId, Long subsystemId) {
        if (scope.all()) {
            return true;
        }
        if (projectId != null && scope.projectIds().contains(projectId)) {
            return true;
        }
        if (systemId != null && scope.appSystemIds().contains(systemId)) {
            return true;
        }
        if (subsystemId != null && scope.appSubsystemIds().contains(subsystemId)) {
            return true;
        }
        Long dept = resolveDevDept(systemId, subsystemId, projectId);
        return dept != null && scope.orgUnitIds().contains(dept);
    }

    private boolean toolInstanceSourceAllowed(String toolInstanceCode, EffectiveScope scope) {
        if (scope.sourceTypeIds() == null || scope.sourceTypeIds().isEmpty()) {
            return true;
        }
        if (toolInstanceCode == null || toolInstanceCode.isBlank()) {
            return true;
        }
        Long sourceTypeId = toolInstanceRepository.findByCode(toolInstanceCode.trim())
                .map(ToolInstance::getToolTypeId)
                .flatMap(toolTypeRepository::findById)
                .map(ToolType::getSourceTypeId)
                .orElse(null);
        return scope.sourceTypeAllowed(sourceTypeId);
    }

    /** 系统模块开发部门 → 系统开发部门 → 业务/归属部门 → 项目业主部门 */
    private Long resolveDevDept(Long systemId, Long subsystemId, Long projectId) {
        Long parentSystemId = systemId;
        if (subsystemId != null) {
            AppSubsystem sub = appSubsystemRepository.findById(subsystemId).orElse(null);
            if (sub != null) {
                if (sub.getDevDeptId() != null) {
                    return sub.getDevDeptId();
                }
                if (sub.getBizDeptId() != null) {
                    return sub.getBizDeptId();
                }
                if (parentSystemId == null) {
                    parentSystemId = sub.getAppSystemId();
                }
            }
        }
        if (parentSystemId != null) {
            AppSystem sys = appSystemRepository.findById(parentSystemId).orElse(null);
            if (sys != null) {
                if (sys.getDevDeptId() != null) {
                    return sys.getDevDeptId();
                }
                if (sys.getBizDeptId() != null) {
                    return sys.getBizDeptId();
                }
                if (sys.getDeptId() != null) {
                    return sys.getDeptId();
                }
            }
        }
        if (projectId != null) {
            return projectAssetRepository.findById(projectId).map(ProjectAsset::getOwnerDeptId).orElse(null);
        }
        return null;
    }

    private Set<Long> expandSubsystemsUnderSystems(Set<Long> systemIds) {
        if (systemIds == null || systemIds.isEmpty()) {
            return Set.of();
        }
        Set<Long> out = new HashSet<>();
        for (Long systemId : systemIds) {
            if (systemId == null) {
                continue;
            }
            for (AppSubsystem sub : appSubsystemRepository.findByAppSystemId(systemId)) {
                if (sub.getId() != null) {
                    out.add(sub.getId());
                }
            }
        }
        return out;
    }

    private Set<Long> expandOrgUnits(Set<Long> roots) {
        if (roots.isEmpty()) {
            return Set.of();
        }
        List<OrgUnit> all = orgUnitRepository.findAllByOrderBySortOrderAsc();
        Map<Long, List<Long>> children = all.stream()
                .filter(o -> o.getParentId() != null)
                .collect(Collectors.groupingBy(
                        OrgUnit::getParentId,
                        Collectors.mapping(OrgUnit::getId, Collectors.toList())));
        Set<Long> result = new HashSet<>();
        for (Long root : roots) {
            collectDescendants(root, children, result);
        }
        return result;
    }

    private void collectDescendants(Long id, Map<Long, List<Long>> children, Set<Long> out) {
        if (!out.add(id)) {
            return;
        }
        for (Long child : children.getOrDefault(id, List.of())) {
            collectDescendants(child, children, out);
        }
    }
}
