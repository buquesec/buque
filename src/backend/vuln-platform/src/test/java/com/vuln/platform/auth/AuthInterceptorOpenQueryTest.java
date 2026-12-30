package com.vuln.platform.auth;

import com.vuln.platform.repository.SysUserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(MockitoExtension.class)
class AuthInterceptorOpenQueryTest {

    @Mock
    SessionStore sessionStore;
    @Mock
    SysUserRepository sysUserRepository;

    @Test
    void openQueryGetDoesNotRequireLogin() {
        AuthInterceptor interceptor = new AuthInterceptor(sessionStore, sysUserRepository);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/open/projects/P1/vulnerabilities");
        assertTrue(interceptor.preHandle(request, new MockHttpServletResponse(), new Object()));
    }

    @Test
    void otherOpenPathStillRequiresLogin() {
        AuthInterceptor interceptor = new AuthInterceptor(sessionStore, sysUserRepository);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/open/unknown");
        assertThrows(ResponseStatusException.class,
                () -> interceptor.preHandle(request, new MockHttpServletResponse(), new Object()));
    }
}
