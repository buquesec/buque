package com.vuln.platform.auth;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.service.PasswordPolicyService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;

@Service
@RequiredArgsConstructor
public class AuthService {

    public static final String DEFAULT_PASSWORD = "Vuln@2026";

    private final SysUserRepository sysUserRepository;
    private final SessionStore sessionStore;
    private final PasswordPolicyService passwordPolicyService;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Transactional(readOnly = true)
    public SessionStore.Session login(String username, String password) {
        if (username == null || username.isBlank() || password == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "用户名/邮箱或密码错误");
        }
        SysUser user = resolveLoginUser(username.trim());
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "账号已禁用");
        }
        if (user.getPasswordHash() == null || !passwordEncoder.matches(password, user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "用户名/邮箱或密码错误");
        }
        boolean mustChange = passwordPolicyService.requiresPasswordChange(user);
        return sessionStore.create(user.getId(), user.getUsername(), mustChange);
    }

    /** 优先按用户名精确匹配；未命中且输入含 @ 时再按邮箱（忽略大小写）。 */
    private SysUser resolveLoginUser(String identity) {
        return sysUserRepository.findByUsername(identity)
                .orElseGet(() -> {
                    if (!identity.contains("@")) {
                        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "用户名/邮箱或密码错误");
                    }
                    var matches = sysUserRepository.findByEmailIgnoreCase(identity).stream()
                            .filter(u -> u.getEmail() != null && !u.getEmail().isBlank())
                            .toList();
                    if (matches.isEmpty()) {
                        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "用户名/邮箱或密码错误");
                    }
                    if (matches.size() > 1) {
                        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "该邮箱对应多个账号，请使用用户名登录");
                    }
                    return matches.get(0);
                });
    }

    @Transactional
    public void changePassword(Long userId, String oldPassword, String newPassword) {
        SysUser user = sysUserRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "user not found"));
        if (user.getPasswordHash() == null || !passwordEncoder.matches(oldPassword, user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "原密码不正确");
        }
        if (newPassword != null && newPassword.equals(oldPassword)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "新密码不能与原密码相同");
        }
        applyPassword(user, newPassword, false);
        sysUserRepository.save(user);
    }

    /** Admin reset: no old password required. */
    @Transactional
    public void resetPassword(Long userId, String newPassword) {
        SysUser user = sysUserRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "user not found"));
        applyPassword(user, newPassword, DEFAULT_PASSWORD.equals(newPassword));
        sysUserRepository.save(user);
    }

    public String encodePassword(String raw) {
        passwordPolicyService.validateNewPassword(raw);
        return passwordEncoder.encode(raw);
    }

    public void applyPassword(SysUser user, String raw, boolean forceNextLogin) {
        if (DEFAULT_PASSWORD.equals(raw) && !forceNextLogin) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能使用系统初始密码，请设置其他密码");
        }
        user.setPasswordHash(encodePassword(raw));
        user.setPasswordChangedAt(OffsetDateTime.now());
        user.setMustChangePassword(forceNextLogin || DEFAULT_PASSWORD.equals(raw));
        user.setUpdatedAt(OffsetDateTime.now());
    }

    public void assertOldPassword(SysUser user, String oldPassword) {
        if (user.getPasswordHash() == null || !passwordEncoder.matches(oldPassword, user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "原密码不正确");
        }
    }

    public void logout(String token) {
        sessionStore.remove(token);
    }
}
