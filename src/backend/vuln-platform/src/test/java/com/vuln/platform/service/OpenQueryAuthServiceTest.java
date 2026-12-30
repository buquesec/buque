package com.vuln.platform.service;

import com.vuln.platform.domain.OpenQueryKey;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.OpenIntegrationRepository;
import com.vuln.platform.repository.OpenQueryKeyRepository;
import com.vuln.platform.repository.OpenQueryKeyScopeRepository;
import com.vuln.platform.repository.SysUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OpenQueryAuthServiceTest {

    @Mock
    OpenQueryKeyRepository keyRepository;
    @Mock
    OpenQueryKeyScopeRepository scopeRepository;
    @Mock
    OpenIntegrationRepository integrationRepository;
    @Mock
    SysUserRepository sysUserRepository;
    @Mock
    DataScopeService dataScopeService;

    OpenQueryAuthService service;

    @BeforeEach
    void setUp() {
        service = new OpenQueryAuthService(
                keyRepository, scopeRepository, integrationRepository, sysUserRepository, dataScopeService);
    }

    @Test
    void hashHitAcceptsActiveAccountKey() {
        String plain = "vq_account_key_plain";
        OpenQueryKey key = activeUserKey(plain, 9L);
        SysUser user = new SysUser();
        user.setId(9L);
        user.setStatus("ACTIVE");
        when(keyRepository.findByKeyHash(OpenQueryKeyHasher.sha256Hex(plain))).thenReturn(Optional.of(key));
        when(sysUserRepository.findById(9L)).thenReturn(Optional.of(user));
        when(dataScopeService.resolveForUser(9L)).thenReturn(DataScopeService.EffectiveScope.allAccess());

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Api-Key", plain);
        OpenQueryAuthService.QueryPrincipal principal = service.requireKey(request);
        assertEquals(key.getId(), principal.key().getId());
    }

    @Test
    void disabledKeyIsUnauthorized() {
        String plain = "vq_disabled_key";
        OpenQueryKey key = activeUserKey(plain, 9L);
        key.setStatus(OpenQueryKey.STATUS_DISABLED);
        when(keyRepository.findByKeyHash(OpenQueryKeyHasher.sha256Hex(plain))).thenReturn(Optional.of(key));

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Api-Key", plain);
        ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> service.requireKey(request));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatusCode());
    }

    @Test
    void toolInstanceKeyCannotQuery() {
        String toolKey = "tool-instance-plain-key";
        when(keyRepository.findByKeyHash(OpenQueryKeyHasher.sha256Hex(toolKey))).thenReturn(Optional.empty());

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Api-Key", toolKey);
        ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> service.requireKey(request));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatusCode());
    }

    @Test
    void missingKeyIsUnauthorized() {
        ResponseStatusException ex = assertThrows(
                ResponseStatusException.class, () -> service.requireKey(new MockHttpServletRequest()));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatusCode());
    }

    @Test
    void disabledUserCannotQuery() {
        String plain = "vq_user_disabled";
        OpenQueryKey key = activeUserKey(plain, 9L);
        SysUser user = new SysUser();
        user.setId(9L);
        user.setStatus("DISABLED");
        when(keyRepository.findByKeyHash(OpenQueryKeyHasher.sha256Hex(plain))).thenReturn(Optional.of(key));
        when(sysUserRepository.findById(9L)).thenReturn(Optional.of(user));

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Api-Key", plain);
        ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> service.requireKey(request));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatusCode());
    }

    private static OpenQueryKey activeUserKey(String plain, Long userId) {
        OpenQueryKey key = new OpenQueryKey();
        key.setId(3L);
        key.setKeyHash(OpenQueryKeyHasher.sha256Hex(plain));
        key.setKeyPrefix(OpenQueryKeyHasher.prefixOf(plain));
        key.setBindType(OpenQueryKey.BIND_USER);
        key.setUserId(userId);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        return key;
    }
}
