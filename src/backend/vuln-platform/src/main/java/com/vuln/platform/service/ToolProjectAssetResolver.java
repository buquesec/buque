package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.ToolInstance;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.web.dto.NormalizedFindingDto;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * 将 Sonar projectKey（或其他工具工程名）解析为平台项目/应用/子应用。
 * <p>
 * 优先级：
 * <ol>
 *   <li>payload / DTO 已带的 ID</li>
 *   <li>{@code auth_config.projectMappings[projectKey]}</li>
 *   <li>系统模块 {@code code} 或 {@code alias_names} 精确匹配</li>
 *   <li>应用系统 {@code code} 精确匹配</li>
 *   <li>项目资产 {@code code} 精确匹配</li>
 *   <li>同步请求默认 ID</li>
 * </ol>
 */
@Component
@RequiredArgsConstructor
public class ToolProjectAssetResolver {

    private final AppSubsystemRepository appSubsystemRepository;
    private final AppSystemRepository appSystemRepository;
    private final ProjectAssetRepository projectAssetRepository;

    public void resolve(NormalizedFindingDto dto,
                        Map<String, Object> payload,
                        ToolInstance instance,
                        Long defaultProjectAssetId,
                        Long defaultAppSystemId,
                        Long defaultAppSubsystemId) {
        String projectKey = firstNonBlank(
                str(payload.get("sonarProjectKey")),
                str(payload.get("project")),
                str(payload.get("projectKey")),
                extractProjectFromExternalId(dto.getExternalId()));

        Map<String, Object> mapped = lookupMapping(instance, projectKey);
        if (dto.getAppSubsystemId() == null && mapped.get("appSubsystemId") != null) {
            dto.setAppSubsystemId(toLong(mapped.get("appSubsystemId")));
        }
        if (dto.getAppSystemId() == null && mapped.get("appSystemId") != null) {
            dto.setAppSystemId(toLong(mapped.get("appSystemId")));
        }
        if (dto.getProjectAssetId() == null && mapped.get("projectAssetId") != null) {
            dto.setProjectAssetId(toLong(mapped.get("projectAssetId")));
        }

        if (projectKey != null) {
            if (dto.getAppSubsystemId() == null) {
                findSubsystem(projectKey).ifPresent(sub -> {
                    dto.setAppSubsystemId(sub.getId());
                    if (dto.getAppSystemId() == null) {
                        dto.setAppSystemId(sub.getAppSystemId());
                    }
                });
            }
            if (dto.getAppSystemId() == null) {
                appSystemRepository.findByCode(projectKey).ifPresent(sys -> dto.setAppSystemId(sys.getId()));
            }
            if (dto.getProjectAssetId() == null) {
                projectAssetRepository.findByCode(projectKey).ifPresent(p -> dto.setProjectAssetId(p.getId()));
            }
        }

        if (dto.getProjectAssetId() == null && defaultProjectAssetId != null) {
            dto.setProjectAssetId(defaultProjectAssetId);
        }
        if (dto.getAppSystemId() == null && defaultAppSystemId != null) {
            dto.setAppSystemId(defaultAppSystemId);
        }
        if (dto.getAppSubsystemId() == null && defaultAppSubsystemId != null) {
            dto.setAppSubsystemId(defaultAppSubsystemId);
        }

        // 系统模块已定位但系统未定位时，从系统模块反填
        if (dto.getAppSubsystemId() != null && dto.getAppSystemId() == null) {
            appSubsystemRepository.findById(dto.getAppSubsystemId())
                    .ifPresent(sub -> dto.setAppSystemId(sub.getAppSystemId()));
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> lookupMapping(ToolInstance instance, String projectKey) {
        if (projectKey == null || instance.getAuthConfig() == null) {
            return Map.of();
        }
        Object raw = instance.getAuthConfig().get("projectMappings");
        if (!(raw instanceof Map<?, ?> map)) {
            return Map.of();
        }
        Object entry = map.get(projectKey);
        if (entry == null) {
            // 忽略大小写
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (projectKey.equalsIgnoreCase(String.valueOf(e.getKey()))) {
                    entry = e.getValue();
                    break;
                }
            }
        }
        if (!(entry instanceof Map<?, ?> em)) {
            return Map.of();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        em.forEach((k, v) -> out.put(String.valueOf(k), v));
        return out;
    }

    private Optional<AppSubsystem> findSubsystem(String projectKey) {
        Optional<AppSubsystem> byCode = appSubsystemRepository.findByCode(projectKey);
        if (byCode.isPresent()) {
            return byCode;
        }
        String needle = projectKey.trim().toLowerCase(Locale.ROOT);
        List<AppSubsystem> all = appSubsystemRepository.findAll();
        for (AppSubsystem sub : all) {
            if (sub.getAliasNames() == null || sub.getAliasNames().isBlank()) {
                continue;
            }
            for (String alias : sub.getAliasNames().split("[,;\\s]+")) {
                if (!alias.isBlank() && alias.trim().toLowerCase(Locale.ROOT).equals(needle)) {
                    return Optional.of(sub);
                }
            }
        }
        return Optional.empty();
    }

    private static String extractProjectFromExternalId(String externalId) {
        if (externalId == null || !externalId.contains(":")) {
            return null;
        }
        // Test-1:AXYZ or Test-1:hotspot:AXYZ
        return externalId.substring(0, externalId.indexOf(':'));
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) {
            return null;
        }
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return null;
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static Long toLong(Object o) {
        if (o == null) {
            return null;
        }
        if (o instanceof Number n) {
            return n.longValue();
        }
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
