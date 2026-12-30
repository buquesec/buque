package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSubsystemVersion;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.AppSystemVersion;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSubsystemVersionRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.AppSystemVersionRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class AssetVersionService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final AppSystemVersionRepository systemVersionRepository;
    private final AppSubsystemVersionRepository subsystemVersionRepository;

    @Transactional(readOnly = true)
    public Map<Long, List<Map<String, Object>>> systemVersionsBySystemIds(List<Long> systemIds) {
        if (systemIds == null || systemIds.isEmpty()) {
            return Map.of();
        }
        return systemVersionRepository.findByAppSystemIdInOrderByCreatedAtDesc(systemIds).stream()
                .collect(Collectors.groupingBy(
                        AppSystemVersion::getAppSystemId,
                        LinkedHashMap::new,
                        Collectors.mapping(this::toSystemVersionView, Collectors.toList())));
    }

    @Transactional(readOnly = true)
    public Map<Long, List<Map<String, Object>>> subsystemVersionsBySubsystemIds(List<Long> subsystemIds) {
        if (subsystemIds == null || subsystemIds.isEmpty()) {
            return Map.of();
        }
        return subsystemVersionRepository.findByAppSubsystemIdInOrderByCreatedAtDesc(subsystemIds).stream()
                .collect(Collectors.groupingBy(
                        AppSubsystemVersion::getAppSubsystemId,
                        LinkedHashMap::new,
                        Collectors.mapping(this::toSubsystemVersionView, Collectors.toList())));
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSystemVersions(Long systemId) {
        requireSystem(systemId);
        return systemVersionRepository.findByAppSystemIdOrderByCreatedAtDesc(systemId).stream()
                .map(this::toSystemVersionView)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSubsystemVersions(Long subsystemId) {
        requireSubsystem(subsystemId);
        return subsystemVersionRepository.findByAppSubsystemIdOrderByCreatedAtDesc(subsystemId).stream()
                .map(this::toSubsystemVersionView)
                .toList();
    }

    @Transactional
    public Map<String, Object> createSystemVersion(Long systemId, Map<String, Object> body, Long createdBy) {
        requireSystem(systemId);
        String version = requireVersion(body.get("version"));
        if (systemVersionRepository.findByAppSystemIdAndVersion(systemId, version).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "版本号已存在");
        }
        boolean setLatest = bool(body.get("setLatest"), true);
        if (setLatest) {
            systemVersionRepository.clearLatest(systemId);
        }
        AppSystemVersion v = new AppSystemVersion();
        v.setAppSystemId(systemId);
        v.setVersion(version);
        v.setRemark(str(body.get("remark")));
        v.setLatest(setLatest || systemVersionRepository.findByAppSystemIdOrderByCreatedAtDesc(systemId).isEmpty());
        v.setReleasedAt(parseReleasedAt(body.get("releasedAt")));
        v.setCreatedBy(createdBy);
        v.setCreatedAt(OffsetDateTime.now());
        return toSystemVersionView(systemVersionRepository.save(v));
    }

    @Transactional
    public Map<String, Object> createSubsystemVersion(Long subsystemId, Map<String, Object> body, Long createdBy) {
        requireSubsystem(subsystemId);
        String version = requireVersion(body.get("version"));
        if (subsystemVersionRepository.findByAppSubsystemIdAndVersion(subsystemId, version).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "版本号已存在");
        }
        boolean setLatest = bool(body.get("setLatest"), true);
        if (setLatest) {
            subsystemVersionRepository.clearLatest(subsystemId);
        }
        AppSubsystemVersion v = new AppSubsystemVersion();
        v.setAppSubsystemId(subsystemId);
        v.setVersion(version);
        v.setRemark(str(body.get("remark")));
        v.setLatest(setLatest || subsystemVersionRepository.findByAppSubsystemIdOrderByCreatedAtDesc(subsystemId).isEmpty());
        v.setReleasedAt(parseReleasedAt(body.get("releasedAt")));
        v.setCreatedBy(createdBy);
        v.setCreatedAt(OffsetDateTime.now());
        return toSubsystemVersionView(subsystemVersionRepository.save(v));
    }

    @Transactional
    public Map<String, Object> updateSystemVersion(Long systemId, Long versionId, Map<String, Object> body) {
        AppSystemVersion v = requireSystemVersion(systemId, versionId);
        if (body.containsKey("version")) {
            String version = requireVersion(body.get("version"));
            systemVersionRepository.findByAppSystemIdAndVersion(systemId, version)
                    .filter(other -> !other.getId().equals(versionId))
                    .ifPresent(x -> {
                        throw new ResponseStatusException(HttpStatus.CONFLICT, "版本号已存在");
                    });
            v.setVersion(version);
        }
        if (body.containsKey("remark")) {
            v.setRemark(str(body.get("remark")));
        }
        if (body.containsKey("releasedAt")) {
            v.setReleasedAt(parseReleasedAt(body.get("releasedAt")));
        }
        return toSystemVersionView(systemVersionRepository.save(v));
    }

    @Transactional
    public Map<String, Object> updateSubsystemVersion(Long subsystemId, Long versionId, Map<String, Object> body) {
        AppSubsystemVersion v = requireSubsystemVersion(subsystemId, versionId);
        if (body.containsKey("version")) {
            String version = requireVersion(body.get("version"));
            subsystemVersionRepository.findByAppSubsystemIdAndVersion(subsystemId, version)
                    .filter(other -> !other.getId().equals(versionId))
                    .ifPresent(x -> {
                        throw new ResponseStatusException(HttpStatus.CONFLICT, "版本号已存在");
                    });
            v.setVersion(version);
        }
        if (body.containsKey("remark")) {
            v.setRemark(str(body.get("remark")));
        }
        if (body.containsKey("releasedAt")) {
            v.setReleasedAt(parseReleasedAt(body.get("releasedAt")));
        }
        return toSubsystemVersionView(subsystemVersionRepository.save(v));
    }

    @Transactional
    public Map<String, Object> setSystemLatest(Long systemId, Long versionId) {
        AppSystemVersion v = requireSystemVersion(systemId, versionId);
        systemVersionRepository.clearLatest(systemId);
        v.setLatest(true);
        return toSystemVersionView(systemVersionRepository.save(v));
    }

    @Transactional
    public Map<String, Object> setSubsystemLatest(Long subsystemId, Long versionId) {
        AppSubsystemVersion v = requireSubsystemVersion(subsystemId, versionId);
        subsystemVersionRepository.clearLatest(subsystemId);
        v.setLatest(true);
        return toSubsystemVersionView(subsystemVersionRepository.save(v));
    }

    @Transactional
    public void deleteSystemVersion(Long systemId, Long versionId) {
        AppSystemVersion v = requireSystemVersion(systemId, versionId);
        if (v.isLatest()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能删除最新版本");
        }
        boolean wasLatest = v.isLatest();
        systemVersionRepository.delete(v);
        if (wasLatest) {
            List<AppSystemVersion> remain = systemVersionRepository.findByAppSystemIdOrderByCreatedAtDesc(systemId);
            if (!remain.isEmpty()) {
                AppSystemVersion next = remain.get(0);
                next.setLatest(true);
                systemVersionRepository.save(next);
            }
        }
    }

    @Transactional
    public void deleteSubsystemVersion(Long subsystemId, Long versionId) {
        AppSubsystemVersion v = requireSubsystemVersion(subsystemId, versionId);
        if (v.isLatest()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能删除最新版本");
        }
        boolean wasLatest = v.isLatest();
        subsystemVersionRepository.delete(v);
        if (wasLatest) {
            List<AppSubsystemVersion> remain = subsystemVersionRepository.findByAppSubsystemIdOrderByCreatedAtDesc(subsystemId);
            if (!remain.isEmpty()) {
                AppSubsystemVersion next = remain.get(0);
                next.setLatest(true);
                subsystemVersionRepository.save(next);
            }
        }
    }

    @Transactional(readOnly = true)
    public AppSystemVersion resolveSystemVersion(Long systemId, Long versionId) {
        if (systemId == null && versionId == null) {
            return null;
        }
        if (versionId != null) {
            AppSystemVersion v = systemVersionRepository.findById(versionId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "应用系统版本不存在"));
            if (systemId != null && !systemId.equals(v.getAppSystemId())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统版本与应用系统不匹配");
            }
            return v;
        }
        return systemVersionRepository.findByAppSystemIdAndLatestTrue(systemId).orElse(null);
    }

    @Transactional(readOnly = true)
    public AppSubsystemVersion resolveSubsystemVersion(Long subsystemId, Long versionId) {
        if (subsystemId == null && versionId == null) {
            return null;
        }
        if (versionId != null) {
            AppSubsystemVersion v = subsystemVersionRepository.findById(versionId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统模块版本不存在"));
            if (subsystemId != null && !subsystemId.equals(v.getAppSubsystemId())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统模块版本与系统模块不匹配");
            }
            return v;
        }
        return subsystemVersionRepository.findByAppSubsystemIdAndLatestTrue(subsystemId).orElse(null);
    }

    public static void putLatestFields(Map<String, Object> view, List<Map<String, Object>> versions) {
        List<Map<String, Object>> list = versions == null ? List.of() : versions;
        view.put("versions", list);
        Map<String, Object> latest = list.stream()
                .filter(m -> Boolean.TRUE.equals(m.get("latest")))
                .findFirst()
                .orElse(list.isEmpty() ? null : list.get(0));
        if (latest == null) {
            view.put("latestVersion", null);
            view.put("latestVersionId", null);
        } else {
            view.put("latestVersion", latest.get("version"));
            view.put("latestVersionId", latest.get("id"));
        }
    }

    private Map<String, Object> toSystemVersionView(AppSystemVersion v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("appSystemId", v.getAppSystemId());
        m.put("version", v.getVersion());
        m.put("remark", v.getRemark());
        m.put("latest", v.isLatest());
        m.put("releasedAt", v.getReleasedAt());
        m.put("createdBy", v.getCreatedBy());
        m.put("createdAt", v.getCreatedAt());
        return m;
    }

    private Map<String, Object> toSubsystemVersionView(AppSubsystemVersion v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("appSubsystemId", v.getAppSubsystemId());
        m.put("version", v.getVersion());
        m.put("remark", v.getRemark());
        m.put("latest", v.isLatest());
        m.put("releasedAt", v.getReleasedAt());
        m.put("createdBy", v.getCreatedBy());
        m.put("createdAt", v.getCreatedAt());
        return m;
    }

    private AppSystem requireSystem(Long id) {
        return appSystemRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "app system not found"));
    }

    private AppSubsystem requireSubsystem(Long id) {
        return appSubsystemRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "subsystem not found"));
    }

    private AppSystemVersion requireSystemVersion(Long systemId, Long versionId) {
        AppSystemVersion v = systemVersionRepository.findById(versionId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "version not found"));
        if (!systemId.equals(v.getAppSystemId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "version not in system");
        }
        return v;
    }

    private AppSubsystemVersion requireSubsystemVersion(Long subsystemId, Long versionId) {
        AppSubsystemVersion v = subsystemVersionRepository.findById(versionId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "version not found"));
        if (!subsystemId.equals(v.getAppSubsystemId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "version not in subsystem");
        }
        return v;
    }

    private static String requireVersion(Object o) {
        String v = str(o);
        if (v == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "version required");
        }
        if (v.length() > 64) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "version too long");
        }
        return v;
    }

    private static OffsetDateTime parseReleasedAt(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            if (s.length() == 10) {
                return LocalDate.parse(s).atStartOfDay(ZONE).toOffsetDateTime();
            }
            return OffsetDateTime.parse(s);
        } catch (DateTimeParseException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid releasedAt");
        }
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static boolean bool(Object o, boolean def) {
        if (o == null) {
            return def;
        }
        if (o instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(o));
    }
}
