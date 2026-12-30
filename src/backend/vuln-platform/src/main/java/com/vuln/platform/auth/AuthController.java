package com.vuln.platform.auth;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.service.DataScopeService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.web.CurrentUserResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.NotBlank;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final SysUserRepository sysUserRepository;
    private final CurrentUserResolver currentUserResolver;
    private final DataScopeService dataScopeService;
    private final com.vuln.platform.repository.UserRoleRepository userRoleRepository;
    private final com.vuln.platform.repository.RoleRepository roleRepository;
    private final com.vuln.platform.repository.RoleDataScopeRepository roleDataScopeRepository;
    private final com.vuln.platform.service.RoleConfigService roleConfigService;
    private final OpLogService opLogService;
    private final SessionStore sessionStore;
    private final com.vuln.platform.service.PasswordPolicyService passwordPolicyService;
    private final LoginGuardService loginGuardService;

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody LoginRequest body, HttpServletRequest request) {
        String ip = LoginGuardService.clientIp(request);
        loginGuardService.assertAllowed(body.getUsername(), ip, body.getCaptchaId(), body.getCaptchaCode());
        try {
            SessionStore.Session session = authService.login(body.getUsername(), body.getPassword());
            loginGuardService.clear(body.getUsername(), ip);
            SysUser user = sysUserRepository.findById(session.userId()).orElseThrow();
            opLogService.info(OpLogService.CAT_AUTH, "LOGIN", "用户登录成功",
                    "username=" + user.getUsername(), user, request);
            Map<String, Object> resp = new HashMap<>();
            resp.put("token", session.token());
            resp.put("username", user.getUsername());
            resp.put("displayName", user.getDisplayName());
            resp.put("userId", user.getId());
            resp.put("defaultPasswordHint", AuthService.DEFAULT_PASSWORD);
            resp.put("mustChangePassword", session.mustChangePassword());
            putSessionMeta(resp, session);
            return resp;
        } catch (ResponseStatusException ex) {
            loginGuardService.recordFailure(body.getUsername(), ip);
            opLogService.error(OpLogService.CAT_AUTH, "LOGIN_FAIL", "用户登录失败",
                    ex.getReason() == null ? "unauthorized" : ex.getReason(),
                    body.getUsername(), request);
            throw loginGuardService.enrichFailure(ex, body.getUsername(), ip);
        }
    }

    @GetMapping("/captcha")
    public Map<String, Object> captcha(@RequestParam(required = false) String username, HttpServletRequest request) {
        return loginGuardService.issueCaptcha(username, LoginGuardService.clientIp(request));
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest request) {
        SysUser user = null;
        try {
            user = currentUserResolver.resolve(request);
        } catch (Exception ignored) {
            // token may already be invalid
        }
        String token = extractBearer(request);
        authService.logout(token);
        if (user != null) {
            opLogService.info(OpLogService.CAT_AUTH, "LOGOUT", "用户退出登录",
                    "username=" + user.getUsername(), user, request);
        }
        return Map.of("ok", true);
    }

    @PostMapping("/change-password")
    public Map<String, Object> changePassword(@RequestBody ChangePasswordRequest body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        try {
            authService.changePassword(user.getId(), body.getOldPassword(), body.getNewPassword());
            String token = extractBearer(request);
            sessionStore.clearMustChangePassword(token);
            opLogService.warn(OpLogService.CAT_AUTH, "CHANGE_PASSWORD", "修改密码成功",
                    "username=" + user.getUsername(), user, request);
            return Map.of("ok", true);
        } catch (ResponseStatusException ex) {
            opLogService.error(OpLogService.CAT_AUTH, "CHANGE_PASSWORD_FAIL", "修改密码失败",
                    ex.getReason(), user.getUsername(), request);
            throw ex;
        }
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        List<Long> roleIds = userRoleRepository.findByUserId(user.getId()).stream()
                .map(com.vuln.platform.domain.UserRole::getRoleId).toList();
        List<com.vuln.platform.domain.Role> roles = roleRepository.findAllById(roleIds);
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        Map<String, Object> body = new HashMap<>();
        body.put("user", Map.of(
                "id", user.getId(),
                "username", user.getUsername(),
                "displayName", user.getDisplayName(),
                "email", user.getEmail() == null ? "" : user.getEmail(),
                "orgUnitId", user.getOrgUnitId() == null ? "" : user.getOrgUnitId(),
                "status", user.getStatus()
        ));
        body.put("roles", roles.stream().map(com.vuln.platform.domain.Role::getCode).collect(Collectors.toList()));
        body.put("roleNames", roles.stream().map(com.vuln.platform.domain.Role::getName).collect(Collectors.toList()));
        body.put("roleIds", roleIds);
        body.put("menus", roleConfigService.resolveMenusForUser(user.getId()));
        body.put("mustChangePassword", passwordPolicyService.requiresPasswordChange(user)
                || (tokenMustChange(request)));
        var expiresAt = passwordPolicyService.passwordExpiresAt(user);
        if (expiresAt != null) {
            body.put("passwordExpiresAt", expiresAt.toString());
        }
        body.put("passwordPolicyHint", passwordPolicyService.complexityHint());
        body.put("dataScope", Map.of(
                "all", scope.all(),
                "projectIds", scope.projectIds(),
                "appSystemIds", scope.appSystemIds(),
                "appSubsystemIds", scope.appSubsystemIds(),
                "orgUnitIds", scope.orgUnitIds(),
                "sourceTypeIds", scope.sourceTypeIds()
        ));
        body.put("scopes", roleDataScopeRepository.findByRoleIdIn(roleIds));
        String token = extractBearer(request);
        if (token != null) {
            sessionStore.peek(token).ifPresent(s -> putSessionMeta(body, s));
        } else {
            body.put("sessionIdleTimeoutMinutes", sessionStore.idleTimeoutMinutes());
            body.put("sessionMaxLifetimeMinutes", sessionStore.maxLifetimeMinutes());
        }
        return body;
    }

    private void putSessionMeta(Map<String, Object> body, SessionStore.Session session) {
        body.put("sessionIdleTimeoutMinutes", sessionStore.idleTimeoutMinutes());
        body.put("sessionMaxLifetimeMinutes", sessionStore.maxLifetimeMinutes());
        body.put("sessionCreatedAt", session.createdAt().toString());
        body.put("sessionLastAccessAt", session.lastAccessAt().toString());
        body.put("sessionExpiresAt", sessionStore.effectiveDeadline(session).toString());
    }

    private boolean tokenMustChange(HttpServletRequest request) {
        String token = extractBearer(request);
        if (token == null) {
            return false;
        }
        return sessionStore.peek(token).map(SessionStore.Session::mustChangePassword).orElse(false);
    }

    private static String extractBearer(HttpServletRequest request) {
        String h = request.getHeader("Authorization");
        if (h != null && h.startsWith("Bearer ")) {
            return h.substring(7).trim();
        }
        return null;
    }

    @Getter
    @Setter
    public static class LoginRequest {
        @NotBlank
        private String username;
        @NotBlank
        private String password;
        private String captchaId;
        private String captchaCode;
    }

    @Getter
    @Setter
    public static class ChangePasswordRequest {
        @NotBlank
        private String oldPassword;
        @NotBlank
        private String newPassword;
    }
}
