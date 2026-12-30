package com.vuln.platform.service;

import com.vuln.platform.domain.OpenIntegration;
import com.vuln.platform.domain.OpenQueryKey;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.OpenIntegrationRepository;
import com.vuln.platform.repository.OpenQueryKeyRepository;
import com.vuln.platform.repository.OpenQueryKeyScopeRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.SysUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OpenQueryKeyAdminServiceTest {

    @Mock
    OpenIntegrationRepository integrationRepository;
    @Mock
    OpenQueryKeyRepository keyRepository;
    @Mock
    OpenQueryKeyScopeRepository scopeRepository;
    @Mock
    SysUserRepository sysUserRepository;
    @Mock
    ProjectAssetRepository projectAssetRepository;
    @Mock
    AppSystemRepository appSystemRepository;
    @Mock
    AppSubsystemRepository appSubsystemRepository;
    @Mock
    MenuPermissionService menuPermissionService;

    OpenQueryKeyAdminService service;

    @BeforeEach
    void setUp() {
        service = new OpenQueryKeyAdminService(
                integrationRepository,
                keyRepository,
                scopeRepository,
                sysUserRepository,
                projectAssetRepository,
                appSystemRepository,
                appSubsystemRepository,
                menuPermissionService);
    }

    @Test
    void reissueForUserDisablesOldThenFlushesThenSavesNew() {
        SysUser operator = operator();
        SysUser user = activeUser(9L);
        OpenQueryKey old = activeUserKey(3L, 9L);
        when(sysUserRepository.findById(9L)).thenReturn(Optional.of(user));
        when(keyRepository.findByUserIdAndStatus(9L, OpenQueryKey.STATUS_ACTIVE)).thenReturn(List.of(old));
        when(keyRepository.save(any(OpenQueryKey.class))).thenAnswer(invocation -> invocation.getArgument(0));

        service.issueForUser(operator, 9L);

        assertEquals(OpenQueryKey.STATUS_DISABLED, old.getStatus());
        InOrder order = inOrder(keyRepository);
        order.verify(keyRepository).save(old);
        order.verify(keyRepository).flush();
        order.verify(keyRepository).save(argThat(key ->
                key != old
                        && OpenQueryKey.STATUS_ACTIVE.equals(key.getStatus())
                        && OpenQueryKey.BIND_USER.equals(key.getBindType())
                        && Long.valueOf(9L).equals(key.getUserId())));
    }

    @Test
    void reissueForIntegrationDisablesOldThenFlushesThenSavesNew() {
        SysUser operator = operator();
        OpenIntegration integration = new OpenIntegration();
        integration.setId(4L);
        integration.setName("扫描平台");
        integration.setStatus("ACTIVE");
        OpenQueryKey old = activeIntegrationKey(7L, 4L);
        when(integrationRepository.findById(4L)).thenReturn(Optional.of(integration));
        when(keyRepository.findByIntegrationIdAndStatus(4L, OpenQueryKey.STATUS_ACTIVE)).thenReturn(List.of(old));
        when(keyRepository.save(any(OpenQueryKey.class))).thenAnswer(invocation -> invocation.getArgument(0));

        service.issueForIntegration(operator, 4L, Map.of("scopeAll", true));

        assertEquals(OpenQueryKey.STATUS_DISABLED, old.getStatus());
        InOrder order = inOrder(keyRepository);
        order.verify(keyRepository).save(old);
        order.verify(keyRepository).flush();
        order.verify(keyRepository).save(argThat(key ->
                key != old
                        && OpenQueryKey.STATUS_ACTIVE.equals(key.getStatus())
                        && OpenQueryKey.BIND_INTEGRATION.equals(key.getBindType())
                        && Long.valueOf(4L).equals(key.getIntegrationId())));
    }

    private static SysUser operator() {
        SysUser user = new SysUser();
        user.setId(1L);
        user.setUsername("admin");
        user.setDisplayName("管理员");
        user.setStatus("ACTIVE");
        return user;
    }

    private static SysUser activeUser(Long id) {
        SysUser user = new SysUser();
        user.setId(id);
        user.setUsername("ops");
        user.setDisplayName("运营");
        user.setStatus("ACTIVE");
        return user;
    }

    private static OpenQueryKey activeUserKey(Long id, Long userId) {
        OpenQueryKey key = new OpenQueryKey();
        key.setId(id);
        key.setName("运营");
        key.setKeyPrefix("vq_old");
        key.setKeyHash("a".repeat(64));
        key.setBindType(OpenQueryKey.BIND_USER);
        key.setUserId(userId);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        return key;
    }

    private static OpenQueryKey activeIntegrationKey(Long id, Long integrationId) {
        OpenQueryKey key = new OpenQueryKey();
        key.setId(id);
        key.setName("扫描平台");
        key.setKeyPrefix("vq_old");
        key.setKeyHash("b".repeat(64));
        key.setBindType(OpenQueryKey.BIND_INTEGRATION);
        key.setIntegrationId(integrationId);
        key.setScopeAll(true);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        return key;
    }
}
