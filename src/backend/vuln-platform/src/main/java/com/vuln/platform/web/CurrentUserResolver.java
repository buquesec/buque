package com.vuln.platform.web;

import com.vuln.platform.auth.AuthInterceptor;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.SysUserRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@RequiredArgsConstructor
public class CurrentUserResolver {

    private final SysUserRepository sysUserRepository;

    public SysUser resolve(HttpServletRequest request) {
        Object userIdAttr = request.getAttribute(AuthInterceptor.ATTR_USER_ID);
        if (userIdAttr instanceof Long id) {
            return sysUserRepository.findById(id)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "user not found"));
        }
        Object usernameAttr = request.getAttribute(AuthInterceptor.ATTR_USERNAME);
        if (usernameAttr instanceof String username && !username.isBlank()) {
            return sysUserRepository.findByUsername(username)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "user not found"));
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "请先登录");
    }
}
