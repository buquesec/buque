package com.vuln.platform.service;

import com.vuln.platform.domain.OpenIntegration;
import com.vuln.platform.domain.OpenQueryKey;
import com.vuln.platform.domain.OpenQueryKeyScope;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.OpenIntegrationRepository;
import com.vuln.platform.repository.OpenQueryKeyRepository;
import com.vuln.platform.repository.OpenQueryKeyScopeRepository;
import com.vuln.platform.repository.SysUserRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 开放查询只认 X-Api-Key。工具实例密钥、登录会话都不能代替查询密钥。
 */
@Service
@RequiredArgsConstructor
public class OpenQueryAuthService {

    public record QueryPrincipal(
            OpenQueryKey key,
            DataScopeService.EffectiveScope accountScope,
            boolean integrationAll,
            Set<Long> projectIds,
            Set<Long> appSystemIds,
            Set<Long> appSubsystemIds
    ) {
        public boolean accountBound() {
            return OpenQueryKey.BIND_USER.equals(key.getBindType());
        }
    }

    private final OpenQueryKeyRepository keyRepository;
    private final OpenQueryKeyScopeRepository scopeRepository;
    private final OpenIntegrationRepository integrationRepository;
    private final SysUserRepository sysUserRepository;
    private final DataScopeService dataScopeService;

    public QueryPrincipal requireKey(HttpServletRequest request) {
        String raw = request == null ? null : request.getHeader("X-Api-Key");
        if (raw == null || raw.isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "需要调用密钥");
        }
        // 按哈希查找。工具实例密钥对不上这张表，不能调查询。
        OpenQueryKey key = keyRepository.findByKeyHash(OpenQueryKeyHasher.sha256Hex(raw.trim()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用"));
        if (!OpenQueryKey.STATUS_ACTIVE.equals(key.getStatus())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用");
        }
        if (OpenQueryKey.BIND_USER.equals(key.getBindType())) {
            return accountPrincipal(key);
        }
        if (OpenQueryKey.BIND_INTEGRATION.equals(key.getBindType())) {
            return integrationPrincipal(key);
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用");
    }

    private QueryPrincipal accountPrincipal(OpenQueryKey key) {
        SysUser user = key.getUserId() == null ? null : sysUserRepository.findById(key.getUserId()).orElse(null);
        // 人员停用后，这把密钥不能再查。
        if (user == null || !"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用");
        }
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        return new QueryPrincipal(key, scope, scope.all(), scope.projectIds(), scope.appSystemIds(), scope.appSubsystemIds());
    }

    private QueryPrincipal integrationPrincipal(OpenQueryKey key) {
        OpenIntegration integration = key.getIntegrationId() == null
                ? null
                : integrationRepository.findById(key.getIntegrationId()).orElse(null);
        if (integration == null || !"ACTIVE".equalsIgnoreCase(integration.getStatus())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用");
        }
        if (key.isScopeAll()) {
            return new QueryPrincipal(key, DataScopeService.EffectiveScope.allAccess(), true, Set.of(), Set.of(), Set.of());
        }
        Set<Long> projects = new HashSet<>();
        Set<Long> systems = new HashSet<>();
        Set<Long> subsystems = new HashSet<>();
        List<OpenQueryKeyScope> rows = scopeRepository.findByKeyId(key.getId());
        for (OpenQueryKeyScope row : rows) {
            if (row.getScopeId() == null || row.getScopeType() == null) {
                continue;
            }
            switch (row.getScopeType().toUpperCase()) {
                case "PROJECT" -> projects.add(row.getScopeId());
                case "APP_SYSTEM" -> systems.add(row.getScopeId());
                case "APP_SUBSYSTEM" -> subsystems.add(row.getScopeId());
                default -> {
                }
            }
        }
        // 没勾范围不能查。
        if (projects.isEmpty() && systems.isEmpty() && subsystems.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "调用密钥无效或已停用");
        }
        return new QueryPrincipal(key, null, false, projects, systems, subsystems);
    }
}
