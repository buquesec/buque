package com.vuln.platform.service;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.RoleRepository;
import com.vuln.platform.repository.UserRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class MenuPermissionService {

    private final UserRoleRepository userRoleRepository;
    private final RoleRepository roleRepository;
    private final RoleConfigService roleConfigService;

    public Set<String> menusOf(Long userId) {
        if (userId == null) {
            return Set.of();
        }
        return new HashSet<>(roleConfigService.resolveMenusForUser(userId));
    }

    public boolean hasAny(Long userId, String... codes) {
        if (codes == null || codes.length == 0) {
            return true;
        }
        Set<String> menus = menusOf(userId);
        for (String c : codes) {
            if (c != null && menus.contains(c)) {
                return true;
            }
        }
        return isPlatformAdmin(userId);
    }

    public void requireAny(SysUser user, String... codes) {
        Long userId = user == null ? null : user.getId();
        if (!hasAny(userId, codes)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "无操作权限，请在「角色权限」中勾选：" + Arrays.stream(codes)
                            .filter(c -> c != null && !c.isBlank())
                            .collect(Collectors.joining(" / ")));
        }
    }

    public boolean isPlatformAdmin(Long userId) {
        if (userId == null) {
            return false;
        }
        List<Long> roleIds = userRoleRepository.findByUserId(userId).stream()
                .map(ur -> ur.getRoleId())
                .toList();
        if (roleIds.isEmpty()) {
            return false;
        }
        return roleRepository.findAllById(roleIds).stream()
                .anyMatch(r -> "PLATFORM_ADMIN".equals(r.getCode()));
    }
}
