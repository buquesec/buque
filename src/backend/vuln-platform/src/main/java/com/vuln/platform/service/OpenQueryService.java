package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.ProjectAppSystem;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 开放查询列表和详情。不走列表页的总数快照和页起点，范围条件写进查询。
 */
@Service
@RequiredArgsConstructor
public class OpenQueryService {

    private static final String NOT_FOUND_PROJECT = "找不到该项目";
    private static final String NOT_FOUND_SYSTEM = "找不到该应用系统";
    private static final String NOT_FOUND_SUBSYSTEM = "找不到该系统模块";
    private static final String NOT_FOUND_VULN = "找不到该漏洞";

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAppSystemRepository projectAppSystemRepository;
    private final VulnManagementService vulnManagementService;
    private final VulnListLabelService vulnListLabelService;
    private final DataScopeService dataScopeService;

    public Page<Vulnerability> listByProject(OpenQueryAuthService.QueryPrincipal principal,
                                             String projectCode, int page, int size) {
        ProjectAsset project = projectAssetRepository.findByCode(trim(projectCode))
                .orElseThrow(() -> notFound(NOT_FOUND_PROJECT));
        if (!coversProject(principal, project.getId())) {
            throw notFound(NOT_FOUND_PROJECT);
        }
        Set<Long> linkedSystems = systemsLinkedTo(project.getId());
        Set<Long> linkedSubs = subsystemsUnder(linkedSystems);
        Specification<Vulnerability> spec = baseSpec(principal)
                .and((root, query, cb) -> projectPredicate(root, cb, project.getId(), linkedSystems, linkedSubs));
        return page(spec, page, size);
    }

    public Page<Vulnerability> listByAppSystem(OpenQueryAuthService.QueryPrincipal principal,
                                               String appSystemCode, int page, int size) {
        AppSystem system = appSystemRepository.findByCode(trim(appSystemCode))
                .orElseThrow(() -> notFound(NOT_FOUND_SYSTEM));
        if (!coversAppSystem(principal, system.getId())) {
            throw notFound(NOT_FOUND_SYSTEM);
        }
        Set<Long> subsystemIds = subsystemsUnder(Set.of(system.getId()));
        Specification<Vulnerability> spec = baseSpec(principal)
                .and((root, query, cb) -> appSystemPredicate(root, cb, system.getId(), subsystemIds));
        return page(spec, page, size);
    }

    public Page<Vulnerability> listBySubsystem(OpenQueryAuthService.QueryPrincipal principal,
                                               String subsystemCode, int page, int size) {
        AppSubsystem subsystem = appSubsystemRepository.findByCode(trim(subsystemCode))
                .orElseThrow(() -> notFound(NOT_FOUND_SUBSYSTEM));
        if (!coversSubsystem(principal, subsystem)) {
            throw notFound(NOT_FOUND_SUBSYSTEM);
        }
        Specification<Vulnerability> spec = baseSpec(principal)
                .and((root, query, cb) -> cb.equal(root.get("appSubsystemId"), subsystem.getId()));
        return page(spec, page, size);
    }

    public Vulnerability detail(OpenQueryAuthService.QueryPrincipal principal, String vulnNo) {
        String no = trim(vulnNo);
        if (no.isEmpty()) {
            throw notFound(NOT_FOUND_VULN);
        }
        // 范围写进查询：范围外和真正不存在都当找不到。
        Specification<Vulnerability> spec = baseSpec(principal)
                .and((root, query, cb) -> cb.equal(root.get("vulnNo"), no));
        Vulnerability vuln = vulnerabilityRepository.findOne(spec)
                .orElseThrow(() -> notFound(NOT_FOUND_VULN));
        Vulnerability shown = vulnManagementService.enrichForDisplay(vuln);
        vulnListLabelService.attach(List.of(shown));
        return shown;
    }

    public static int requirePage(Integer page) {
        int value = page == null ? 0 : page;
        if (value < 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "page 从 0 起");
        }
        return value;
    }

    public static int requireSize(Integer size) {
        int value = size == null ? 20 : size;
        if (value < 1 || value > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "size 须在 1 到 200 之间");
        }
        return value;
    }

    private Page<Vulnerability> page(Specification<Vulnerability> spec, int page, int size) {
        Sort sort = Sort.by(Sort.Direction.DESC, "updatedAt").and(Sort.by(Sort.Direction.DESC, "id"));
        Page<Vulnerability> result = vulnerabilityRepository.findAll(spec, PageRequest.of(page, size, sort));
        vulnListLabelService.attach(result.getContent());
        return result;
    }

    private Specification<Vulnerability> baseSpec(OpenQueryAuthService.QueryPrincipal principal) {
        return (root, query, cb) -> cb.and(
                cb.isNull(root.get("deletedAt")),
                keyScopePredicate(principal, root, cb)
        );
    }

    /**
     * 账号密钥跟人员当前数据范围。对接系统按密钥勾选的项目 / 系统 / 模块，项目含空项目挂接。
     */
    private Predicate keyScopePredicate(OpenQueryAuthService.QueryPrincipal principal,
                                        Root<Vulnerability> root, CriteriaBuilder cb) {
        if (principal.accountBound()) {
            return accountScopePredicate(principal.accountScope(), root, cb);
        }
        if (principal.integrationAll()) {
            return cb.conjunction();
        }
        List<Predicate> parts = new ArrayList<>();
        for (Long projectId : principal.projectIds()) {
            Set<Long> linkedSystems = systemsLinkedTo(projectId);
            parts.add(projectPredicate(root, cb, projectId, linkedSystems, subsystemsUnder(linkedSystems)));
        }
        for (Long systemId : principal.appSystemIds()) {
            parts.add(appSystemPredicate(root, cb, systemId, subsystemsUnder(Set.of(systemId))));
        }
        if (!principal.appSubsystemIds().isEmpty()) {
            parts.add(root.get("appSubsystemId").in(principal.appSubsystemIds()));
        }
        if (parts.isEmpty()) {
            return cb.disjunction();
        }
        return cb.or(parts.toArray(Predicate[]::new));
    }

    private Predicate accountScopePredicate(DataScopeService.EffectiveScope scope,
                                            Root<Vulnerability> root, CriteriaBuilder cb) {
        if (scope == null) {
            return cb.disjunction();
        }
        if (scope.all()) {
            return cb.conjunction();
        }
        Predicate assets = cb.or(
                root.get("projectAssetId").in(emptyIds(scope.projectIds())),
                root.get("appSystemId").in(emptyIds(scope.appSystemIds())),
                root.get("appSubsystemId").in(emptyIds(scope.appSubsystemIds())),
                root.get("orgUnitId").in(emptyIds(scope.orgUnitIds()))
        );
        if (scope.sourceTypeIds() == null || scope.sourceTypeIds().isEmpty()) {
            return assets;
        }
        return cb.and(assets, root.get("sourceTypeId").in(scope.sourceTypeIds()));
    }

    private Predicate projectPredicate(Root<Vulnerability> root, CriteriaBuilder cb, Long projectId,
                                       Set<Long> linkedSystems, Set<Long> linkedSubs) {
        Predicate recorded = cb.equal(root.get("projectAssetId"), projectId);
        Predicate projectEmpty = cb.isNull(root.get("projectAssetId"));
        Predicate hangingBySystem = cb.and(
                projectEmpty,
                cb.isNotNull(root.get("appSystemId")),
                root.get("appSystemId").in(emptyIds(linkedSystems))
        );
        // 项目和系统都空时，才用模块所属系统判断挂接。
        Predicate hangingBySubsystem = cb.and(
                projectEmpty,
                cb.isNull(root.get("appSystemId")),
                cb.isNotNull(root.get("appSubsystemId")),
                root.get("appSubsystemId").in(emptyIds(linkedSubs))
        );
        return cb.or(recorded, hangingBySystem, hangingBySubsystem);
    }

    private Predicate appSystemPredicate(Root<Vulnerability> root, CriteriaBuilder cb,
                                         Long systemId, Set<Long> subsystemIds) {
        return cb.or(
                cb.equal(root.get("appSystemId"), systemId),
                root.get("appSubsystemId").in(emptyIds(subsystemIds))
        );
    }

    private boolean coversProject(OpenQueryAuthService.QueryPrincipal principal, Long projectId) {
        if (principal.integrationAll() || (principal.accountBound() && principal.accountScope().all())) {
            return true;
        }
        if (principal.projectIds().contains(projectId)) {
            return true;
        }
        Set<Long> linked = systemsLinkedTo(projectId);
        for (Long systemId : linked) {
            if (coversAppSystem(principal, systemId)) {
                return true;
            }
        }
        if (principal.accountBound()) {
            DataScopeService.EffectiveScope scope = principal.accountScope();
            return dataScopeService.assetsInScope(scope, projectId, null, null);
        }
        return false;
    }

    private boolean coversAppSystem(OpenQueryAuthService.QueryPrincipal principal, Long systemId) {
        if (principal.integrationAll() || (principal.accountBound() && principal.accountScope().all())) {
            return true;
        }
        if (principal.appSystemIds().contains(systemId)) {
            return true;
        }
        for (AppSubsystem sub : appSubsystemRepository.findByAppSystemId(systemId)) {
            if (sub.getId() != null && principal.appSubsystemIds().contains(sub.getId())) {
                return true;
            }
        }
        for (ProjectAppSystem link : projectAppSystemRepository.findByAppSystemIdIn(List.of(systemId))) {
            if (link.getProjectId() != null && principal.projectIds().contains(link.getProjectId())) {
                return true;
            }
        }
        if (principal.accountBound()) {
            return dataScopeService.assetsInScope(principal.accountScope(), null, systemId, null);
        }
        return false;
    }

    private boolean coversSubsystem(OpenQueryAuthService.QueryPrincipal principal, AppSubsystem subsystem) {
        if (principal.integrationAll() || (principal.accountBound() && principal.accountScope().all())) {
            return true;
        }
        if (subsystem.getId() != null && principal.appSubsystemIds().contains(subsystem.getId())) {
            return true;
        }
        if (subsystem.getAppSystemId() != null && coversAppSystem(principal, subsystem.getAppSystemId())) {
            return true;
        }
        if (principal.accountBound()) {
            return dataScopeService.assetsInScope(
                    principal.accountScope(), null, subsystem.getAppSystemId(), subsystem.getId());
        }
        return false;
    }

    private Set<Long> systemsLinkedTo(Long projectId) {
        Set<Long> ids = new HashSet<>();
        for (ProjectAppSystem link : projectAppSystemRepository.findByProjectId(projectId)) {
            if (link.getAppSystemId() != null) {
                ids.add(link.getAppSystemId());
            }
        }
        return ids;
    }

    private Set<Long> subsystemsUnder(Collection<Long> systemIds) {
        Set<Long> ids = new HashSet<>();
        if (systemIds == null || systemIds.isEmpty()) {
            return ids;
        }
        for (AppSubsystem sub : appSubsystemRepository.findByAppSystemIdIn(systemIds)) {
            if (sub.getId() != null) {
                ids.add(sub.getId());
            }
        }
        return ids;
    }

    private static Collection<Long> emptyIds(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of(-1L);
        }
        return ids;
    }

    private static String trim(String value) {
        return value == null ? "" : value.trim();
    }

    private static ResponseStatusException notFound(String message) {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, message);
    }
}
