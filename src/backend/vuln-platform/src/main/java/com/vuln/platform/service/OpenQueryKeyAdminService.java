package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.OpenIntegration;
import com.vuln.platform.domain.OpenQueryKey;
import com.vuln.platform.domain.OpenQueryKeyScope;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.OpenIntegrationRepository;
import com.vuln.platform.repository.OpenQueryKeyRepository;
import com.vuln.platform.repository.OpenQueryKeyScopeRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.SysUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 平台管理员发放、停用、查看调用密钥。普通人员不能自己建。 */
@Service
@RequiredArgsConstructor
public class OpenQueryKeyAdminService {

    private final OpenIntegrationRepository integrationRepository;
    private final OpenQueryKeyRepository keyRepository;
    private final OpenQueryKeyScopeRepository scopeRepository;
    private final SysUserRepository sysUserRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final MenuPermissionService menuPermissionService;

    public void requirePlatformAdmin(SysUser operator) {
        if (operator == null || !menuPermissionService.isPlatformAdmin(operator.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "只有平台管理员能发放、停用和查看调用密钥");
        }
    }

    public List<Map<String, Object>> listIntegrations() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpenIntegration row : integrationRepository.findAllByOrderByIdDesc()) {
            out.add(integrationMap(row));
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createIntegration(SysUser operator, String name) {
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写对接系统名称");
        }
        if (integrationRepository.existsByNameIgnoreCase(trimmed)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "已有同名对接系统");
        }
        OpenIntegration row = new OpenIntegration();
        row.setName(trimmed);
        row.setStatus("ACTIVE");
        row.setCreatedAt(OffsetDateTime.now());
        row.setCreatedBy(operator.getId());
        return integrationMap(integrationRepository.save(row));
    }

    public List<Map<String, Object>> listKeys() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpenQueryKey key : keyRepository.findAllByOrderByIssuedAtDesc()) {
            out.add(keyMap(key, null));
        }
        return out;
    }

    @Transactional
    public Map<String, Object> issueForUser(SysUser operator, Long userId) {
        SysUser user = sysUserRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "找不到该人员"));
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只能给已启用人员发密钥");
        }
        disableActive(keyRepository.findByUserIdAndStatus(userId, OpenQueryKey.STATUS_ACTIVE));
        String plain = OpenQueryKeyHasher.newPlainKey();
        OpenQueryKey key = new OpenQueryKey();
        key.setName(user.getDisplayName() == null || user.getDisplayName().isBlank()
                ? user.getUsername() : user.getDisplayName());
        key.setKeyPrefix(OpenQueryKeyHasher.prefixOf(plain));
        key.setKeyHash(OpenQueryKeyHasher.sha256Hex(plain));
        key.setBindType(OpenQueryKey.BIND_USER);
        key.setUserId(user.getId());
        key.setScopeAll(false);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        key.setIssuedAt(OffsetDateTime.now());
        key.setIssuedBy(operator.getId());
        keyRepository.save(key);
        return keyMap(key, plain);
    }

    @Transactional
    public Map<String, Object> issueForIntegration(SysUser operator, Long integrationId, Map<String, Object> body) {
        OpenIntegration integration = integrationRepository.findById(integrationId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "找不到该对接系统"));
        boolean scopeAll = bool(body == null ? null : body.get("scopeAll"));
        List<Long> projectIds = longList(body == null ? null : body.get("projectIds"));
        List<Long> systemIds = longList(body == null ? null : body.get("appSystemIds"));
        List<Long> subsystemIds = longList(body == null ? null : body.get("appSubsystemIds"));
        if (!scopeAll && projectIds.isEmpty() && systemIds.isEmpty() && subsystemIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请勾选全部，或指定项目、应用系统、系统模块");
        }
        if (!scopeAll) {
            assertAssetsExist(projectIds, systemIds, subsystemIds);
        }
        disableActive(keyRepository.findByIntegrationIdAndStatus(integrationId, OpenQueryKey.STATUS_ACTIVE));
        String plain = OpenQueryKeyHasher.newPlainKey();
        OpenQueryKey key = new OpenQueryKey();
        key.setName(integration.getName());
        key.setKeyPrefix(OpenQueryKeyHasher.prefixOf(plain));
        key.setKeyHash(OpenQueryKeyHasher.sha256Hex(plain));
        key.setBindType(OpenQueryKey.BIND_INTEGRATION);
        key.setIntegrationId(integration.getId());
        key.setScopeAll(scopeAll);
        key.setStatus(OpenQueryKey.STATUS_ACTIVE);
        key.setIssuedAt(OffsetDateTime.now());
        key.setIssuedBy(operator.getId());
        keyRepository.save(key);
        if (!scopeAll) {
            saveScopes(key.getId(), "PROJECT", projectIds);
            saveScopes(key.getId(), "APP_SYSTEM", systemIds);
            saveScopes(key.getId(), "APP_SUBSYSTEM", subsystemIds);
        }
        return keyMap(key, plain);
    }

    @Transactional
    public Map<String, Object> disable(Long keyId) {
        OpenQueryKey key = keyRepository.findById(keyId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "找不到该密钥"));
        if (OpenQueryKey.STATUS_ACTIVE.equals(key.getStatus())) {
            key.setStatus(OpenQueryKey.STATUS_DISABLED);
            key.setDisabledAt(OffsetDateTime.now());
            keyRepository.save(key);
        }
        return keyMap(key, null);
    }

    private void disableActive(List<OpenQueryKey> active) {
        OffsetDateTime now = OffsetDateTime.now();
        for (OpenQueryKey old : active) {
            old.setStatus(OpenQueryKey.STATUS_DISABLED);
            old.setDisabledAt(now);
            keyRepository.save(old);
        }
        // 部分唯一索引只允许一把 ACTIVE。Hibernate 默认刷盘常先 INSERT 再 UPDATE，旧行仍是 ACTIVE 会撞索引，所以先把停用 UPDATE 落库。
        if (!active.isEmpty()) {
            keyRepository.flush();
        }
    }

    private void saveScopes(Long keyId, String type, List<Long> ids) {
        for (Long id : ids) {
            OpenQueryKeyScope row = new OpenQueryKeyScope();
            row.setKeyId(keyId);
            row.setScopeType(type);
            row.setScopeId(id);
            scopeRepository.save(row);
        }
    }

    private void assertAssetsExist(List<Long> projectIds, List<Long> systemIds, List<Long> subsystemIds) {
        for (Long id : projectIds) {
            if (!projectAssetRepository.existsById(id)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "勾选的项目不存在");
            }
        }
        for (Long id : systemIds) {
            if (!appSystemRepository.existsById(id)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "勾选的应用系统不存在");
            }
        }
        for (Long id : subsystemIds) {
            if (!appSubsystemRepository.existsById(id)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "勾选的系统模块不存在");
            }
        }
    }

    private Map<String, Object> integrationMap(OpenIntegration row) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", row.getId());
        m.put("name", row.getName());
        m.put("status", row.getStatus());
        m.put("createdAt", row.getCreatedAt());
        return m;
    }

    private Map<String, Object> keyMap(OpenQueryKey key, String plainKey) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", key.getId());
        m.put("name", key.getName());
        m.put("prefix", key.getKeyPrefix());
        m.put("bindType", key.getBindType());
        m.put("bindLabel", bindLabel(key));
        m.put("userId", key.getUserId());
        m.put("integrationId", key.getIntegrationId());
        m.put("scopeAll", key.isScopeAll());
        m.put("scopes", scopeMaps(key));
        m.put("status", key.getStatus());
        m.put("issuedAt", key.getIssuedAt());
        if (plainKey != null) {
            m.put("plainKey", plainKey);
        }
        return m;
    }

    private String bindLabel(OpenQueryKey key) {
        if (OpenQueryKey.BIND_USER.equals(key.getBindType()) && key.getUserId() != null) {
            return sysUserRepository.findById(key.getUserId())
                    .map(u -> u.getDisplayName() + "（" + u.getUsername() + "）")
                    .orElse("人员 #" + key.getUserId());
        }
        if (OpenQueryKey.BIND_INTEGRATION.equals(key.getBindType()) && key.getIntegrationId() != null) {
            return integrationRepository.findById(key.getIntegrationId())
                    .map(OpenIntegration::getName)
                    .orElse("对接系统 #" + key.getIntegrationId());
        }
        return "";
    }

    private List<Map<String, Object>> scopeMaps(OpenQueryKey key) {
        if (!OpenQueryKey.BIND_INTEGRATION.equals(key.getBindType()) || key.isScopeAll()) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpenQueryKeyScope row : scopeRepository.findByKeyId(key.getId())) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("scopeType", row.getScopeType());
            m.put("scopeId", row.getScopeId());
            m.put("label", scopeLabel(row));
            out.add(m);
        }
        return out;
    }

    private String scopeLabel(OpenQueryKeyScope row) {
        if (row.getScopeId() == null) {
            return "";
        }
        return switch (row.getScopeType() == null ? "" : row.getScopeType()) {
            case "PROJECT" -> projectAssetRepository.findById(row.getScopeId()).map(ProjectAsset::getName).orElse("#" + row.getScopeId());
            case "APP_SYSTEM" -> appSystemRepository.findById(row.getScopeId()).map(AppSystem::getName).orElse("#" + row.getScopeId());
            case "APP_SUBSYSTEM" -> appSubsystemRepository.findById(row.getScopeId()).map(AppSubsystem::getName).orElse("#" + row.getScopeId());
            default -> "#" + row.getScopeId();
        };
    }

    private static boolean bool(Object value) {
        if (value instanceof Boolean b) {
            return b;
        }
        return value != null && "true".equalsIgnoreCase(String.valueOf(value));
    }

    private static List<Long> longList(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<Long> out = new ArrayList<>();
        for (Object item : list) {
            if (item == null) {
                continue;
            }
            try {
                out.add(Long.valueOf(String.valueOf(item)));
            } catch (NumberFormatException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "范围编号无效");
            }
        }
        return out;
    }
}
