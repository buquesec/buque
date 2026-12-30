package com.vuln.platform.auth;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.service.OpenQueryPaths;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
@RequiredArgsConstructor
public class AuthInterceptor implements HandlerInterceptor {

    public static final String ATTR_USER_ID = "authUserId";
    public static final String ATTR_USERNAME = "authUsername";

    private final SessionStore sessionStore;
    private final SysUserRepository sysUserRepository;

    @Value("${vuln.auth.dev-header.enabled:false}")
    private boolean devHeaderEnabled;

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        String path = request.getRequestURI();
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        if (path.startsWith("/api/v1/auth/login")
                || path.startsWith("/api/v1/auth/captcha")
                || path.startsWith("/api/v1/system/branding")
                || path.startsWith("/api/v1/open/webhook/")
                || path.startsWith("/api/v1/open/vulnerabilities/batch")
                || path.equals("/api/v1/open/gate/check")
                || OpenQueryPaths.isOpenQueryGet(request.getMethod(), path)
                || path.startsWith("/actuator")
                || path.startsWith("/swagger")
                || path.startsWith("/api-docs")
                || path.startsWith("/v3/api-docs")) {
            return true;
        }
        if (!path.startsWith("/api/")) {
            return true;
        }

        String auth = request.getHeader("Authorization");
        if (auth != null && auth.startsWith("Bearer ")) {
            String token = auth.substring(7).trim();
            SessionStore.Session session = sessionStore.find(token)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "登录已失效，请重新登录"));
            request.setAttribute(ATTR_USER_ID, session.userId());
            request.setAttribute(ATTR_USERNAME, session.username());
            if (session.mustChangePassword() && !allowWhileMustChangePassword(request.getMethod(), path)) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "密码已过期或为初始密码，请先修改密码");
            }
            return true;
        }

        // 仅本地联调：vuln.auth.dev-header.enabled=true 时允许 X-Username（默认关闭）
        if (devHeaderEnabled) {
            String username = request.getHeader("X-Username");
            if (username != null && !username.isBlank()) {
                SysUser user = sysUserRepository.findByUsername(username.trim())
                        .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "user not found"));
                request.setAttribute(ATTR_USER_ID, user.getId());
                request.setAttribute(ATTR_USERNAME, user.getUsername());
                return true;
            }
        }

        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "请先登录");
    }

    private static boolean allowWhileMustChangePassword(String method, String path) {
        if (path.equals("/api/v1/auth/me")
                || path.equals("/api/v1/auth/change-password")
                || path.equals("/api/v1/auth/logout")) {
            return true;
        }
        return "GET".equalsIgnoreCase(method) && path.equals("/api/v1/system/password-policy");
    }
}
