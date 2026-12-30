package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.OpenQueryKey;
import com.vuln.platform.domain.ProjectAppSystem;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OpenQueryServiceTest {

    @Mock
    VulnerabilityRepository vulnerabilityRepository;
    @Mock
    ProjectAssetRepository projectAssetRepository;
    @Mock
    AppSystemRepository appSystemRepository;
    @Mock
    AppSubsystemRepository appSubsystemRepository;
    @Mock
    ProjectAppSystemRepository projectAppSystemRepository;
    @Mock
    VulnManagementService vulnManagementService;
    @Mock
    VulnListLabelService vulnListLabelService;
    @Mock
    DataScopeService dataScopeService;

    OpenQueryService service;

    @BeforeEach
    void setUp() {
        service = new OpenQueryService(
                vulnerabilityRepository,
                projectAssetRepository,
                appSystemRepository,
                appSubsystemRepository,
                projectAppSystemRepository,
                vulnManagementService,
                vulnListLabelService,
                dataScopeService);
    }

    @Test
    void outOfScopeProjectIsNotFound() {
        ProjectAsset project = new ProjectAsset();
        project.setId(7L);
        project.setCode("PRJ-7");
        when(projectAssetRepository.findByCode("PRJ-7")).thenReturn(Optional.of(project));

        ResponseStatusException ex = assertThrows(
                ResponseStatusException.class,
                () -> service.listByProject(integrationScope(Set.of(99L), Set.of(), Set.of()), "PRJ-7", 0, 20));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatusCode());
    }

    @Test
    void listByAppSystemLoadsModules() {
        AppSystem system = new AppSystem();
        system.setId(10L);
        system.setCode("SYS-10");
        AppSubsystem module = new AppSubsystem();
        module.setId(101L);
        module.setAppSystemId(10L);
        when(appSystemRepository.findByCode("SYS-10")).thenReturn(Optional.of(system));
        when(appSubsystemRepository.findByAppSystemIdIn(any())).thenReturn(List.of(module));
        when(vulnerabilityRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));

        service.listByAppSystem(allAccess(), "SYS-10", 0, 20);

        verify(appSubsystemRepository).findByAppSystemIdIn(any());
        verify(vulnerabilityRepository).findAll(any(Specification.class), any(Pageable.class));
    }

    @Test
    void listByProjectLoadsLinkedSystemsForEmptyProjectHanging() {
        ProjectAsset project = new ProjectAsset();
        project.setId(7L);
        project.setCode("PRJ-7");
        ProjectAppSystem link = new ProjectAppSystem();
        link.setProjectId(7L);
        link.setAppSystemId(10L);
        AppSubsystem module = new AppSubsystem();
        module.setId(101L);
        module.setAppSystemId(10L);
        when(projectAssetRepository.findByCode("PRJ-7")).thenReturn(Optional.of(project));
        when(projectAppSystemRepository.findByProjectId(7L)).thenReturn(List.of(link));
        when(appSubsystemRepository.findByAppSystemIdIn(any())).thenReturn(List.of(module));
        when(vulnerabilityRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));

        service.listByProject(allAccess(), "PRJ-7", 0, 20);

        verify(projectAppSystemRepository).findByProjectId(7L);
        ArgumentCaptor<Specification<Vulnerability>> spec = ArgumentCaptor.forClass(Specification.class);
        verify(vulnerabilityRepository).findAll(spec.capture(), any(Pageable.class));
    }

    @Test
    void detailOutOfScopeIsNotFound() {
        when(vulnerabilityRepository.findOne(any(Specification.class))).thenReturn(Optional.empty());
        ResponseStatusException ex = assertThrows(
                ResponseStatusException.class,
                () -> service.detail(allAccess(), "VUL-MISSING"));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatusCode());
    }

    @Test
    void badPageAndSizeAreRejected() {
        assertEquals(HttpStatus.BAD_REQUEST, assertThrows(ResponseStatusException.class,
                () -> OpenQueryService.requirePage(-1)).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, assertThrows(ResponseStatusException.class,
                () -> OpenQueryService.requireSize(201)).getStatusCode());
    }

    private static OpenQueryAuthService.QueryPrincipal allAccess() {
        OpenQueryKey key = new OpenQueryKey();
        key.setId(1L);
        key.setBindType(OpenQueryKey.BIND_INTEGRATION);
        key.setScopeAll(true);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        return new OpenQueryAuthService.QueryPrincipal(
                key, DataScopeService.EffectiveScope.allAccess(), true, Set.of(), Set.of(), Set.of());
    }

    private static OpenQueryAuthService.QueryPrincipal integrationScope(
            Set<Long> projects, Set<Long> systems, Set<Long> subsystems) {
        OpenQueryKey key = new OpenQueryKey();
        key.setId(2L);
        key.setBindType(OpenQueryKey.BIND_INTEGRATION);
        key.setScopeAll(false);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        return new OpenQueryAuthService.QueryPrincipal(key, null, false, projects, systems, subsystems);
    }
}
