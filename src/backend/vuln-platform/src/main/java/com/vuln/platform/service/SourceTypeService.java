package com.vuln.platform.service;

import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.ToolType;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.ToolTypeRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Configurable platform vulnerability types ({@code source_type}).
 * Excel import and scan ingest match the configured type code or name.
 */
@Service
@RequiredArgsConstructor
public class SourceTypeService {

    private static final Pattern CODE_PATTERN = Pattern.compile("^[A-Z][A-Z0-9_]{0,31}$");

    private final SourceTypeRepository sourceTypeRepository;
    private final ToolTypeRepository toolTypeRepository;
    private final VulnerabilityRepository vulnerabilityRepository;

    public List<SourceType> listEnabled() {
        return sourceTypeRepository.findByEnabledTrueOrderBySortOrderAscIdAsc();
    }

    public Optional<SourceType> resolve(String raw) {
        return resolveIn(sourceTypeRepository.findAll(), raw, false);
    }

    public Optional<SourceType> resolveEnabled(String raw) {
        return resolveIn(sourceTypeRepository.findAll(), raw, true);
    }

    public Optional<Long> resolveEnabledId(String raw) {
        return resolveEnabled(raw).map(SourceType::getId);
    }

    public String importHint() {
        List<SourceType> enabled = listEnabled();
        if (enabled.isEmpty()) {
            return "当前没有启用的漏洞类型，请先在「漏洞信息配置」中维护。";
        }
        List<String> parts = new ArrayList<>();
        for (SourceType st : enabled) {
            if (st.getName() != null && st.getName().equalsIgnoreCase(st.getCode())) {
                parts.add(st.getCode());
            } else {
                parts.add(st.getName() + "（" + st.getCode() + "）");
            }
        }
        return "Excel「来源类型」填写已启用漏洞类型的编码或名称：" + String.join("、", parts) + "。留空默认渗透测试。";
    }

    @Transactional(readOnly = true)
    public Map<String, Object> adminCatalog() {
        List<SourceType> types = sourceTypeRepository.findAll().stream()
                .sorted(Comparator.comparing((SourceType s) -> s.getSortOrder() == null ? 0 : s.getSortOrder())
                        .thenComparing(s -> s.getId() == null ? 0L : s.getId()))
                .toList();
        List<Map<String, Object>> items = new ArrayList<>();
        for (SourceType st : types) {
            Map<String, Object> m = toView(st);
            m.put("usedByVulns", vulnerabilityRepository.countBySourceTypeId(st.getId()));
            m.put("usedByTools", toolTypeRepository.countBySourceTypeId(st.getId()));
            items.add(m);
        }
        List<Map<String, Object>> toolMaps = new ArrayList<>();
        for (ToolType tt : toolTypeRepository.findAll().stream()
                .sorted(Comparator.comparing(ToolType::getName, Comparator.nullsLast(String::compareTo)))
                .toList()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", tt.getId());
            m.put("code", tt.getCode());
            m.put("name", tt.getName());
            m.put("adapterCode", tt.getAdapterCode());
            m.put("sourceTypeId", tt.getSourceTypeId());
            toolMaps.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", items);
        out.put("toolMaps", toolMaps);
        out.put("importHint", importHint());
        return out;
    }

    @Transactional
    public Map<String, Object> saveCatalog(Map<String, Object> body) {
        List<Map<String, Object>> itemPayloads = asMapList(body.get("items"));
        if (itemPayloads.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "至少保留一种漏洞类型");
        }
        List<SourceType> existing = sourceTypeRepository.findAll();
        Map<Long, SourceType> byId = new HashMap<>();
        for (SourceType st : existing) {
            byId.put(st.getId(), st);
        }
        Set<Long> keepIds = new HashSet<>();
        Set<String> seenCodes = new HashSet<>();
        Set<String> seenKeys = new HashSet<>();
        int enabledCount = 0;
        OffsetDateTime now = OffsetDateTime.now();

        for (Map<String, Object> row : itemPayloads) {
            Long id = toLong(row.get("id"));
            SourceType st = id == null ? new SourceType() : byId.get(id);
            if (id != null && st == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞类型不存在：" + id);
            }
            boolean builtIn = id != null && Boolean.TRUE.equals(st.getBuiltIn());
            String code = upper(str(row.get("code")));
            if (code == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞类型编码不能为空");
            }
            if (!CODE_PATTERN.matcher(code).matches()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "编码须为字母开头的大写字母/数字/下划线：" + code);
            }
            if (builtIn && !code.equalsIgnoreCase(st.getCode())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "预置类型编码不可修改：" + st.getCode());
            }
            if (!seenCodes.add(code)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞类型编码重复：" + code);
            }
            String name = str(row.get("name"));
            if (name == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞类型名称不能为空");
            }
            boolean enabled = row.get("enabled") == null || Boolean.parseBoolean(String.valueOf(row.get("enabled")));
            if (enabled) {
                enabledCount++;
            }
            Set<String> ownKeys = new HashSet<>();
            ownKeys.add(normalizeKey(code));
            ownKeys.add(normalizeKey(name));
            ownKeys.remove("");
            for (String k : ownKeys) {
                if (!seenKeys.add(k)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "漏洞类型「" + name + "」的编码或名称与其它类型重复");
                }
            }

            if (st.getCreatedAt() == null) {
                st.setCreatedAt(now);
                st.setBuiltIn(false);
            }
            st.setCode(code);
            st.setName(name);
            st.setEnabled(enabled);
            Integer sort = toInt(row.get("sortOrder"));
            st.setSortOrder(sort == null ? 0 : sort);
            sourceTypeRepository.save(st);
            if (st.getId() != null) {
                keepIds.add(st.getId());
            }
        }

        if (enabledCount == 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "至少启用一种漏洞类型");
        }

        for (SourceType st : existing) {
            if (keepIds.contains(st.getId())) {
                continue;
            }
            if (Boolean.TRUE.equals(st.getBuiltIn())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "预置漏洞类型不可删除：" + st.getName());
            }
            long vulns = vulnerabilityRepository.countBySourceTypeId(st.getId());
            long tools = toolTypeRepository.countBySourceTypeId(st.getId());
            if (vulns > 0 || tools > 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "漏洞类型「" + st.getName() + "」仍被 " + vulns + " 条漏洞 / " + tools + " 个工具类型引用，请先停用或改映射");
            }
            sourceTypeRepository.delete(st);
        }

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> toolMaps = body.get("toolMaps") instanceof List<?> list
                ? list.stream().filter(x -> x instanceof Map<?, ?>).map(x -> (Map<String, Object>) x).toList()
                : List.of();
        Set<Long> validTypeIds = new HashSet<>();
        for (SourceType st : sourceTypeRepository.findAll()) {
            validTypeIds.add(st.getId());
        }
        for (Map<String, Object> row : toolMaps) {
            Long toolTypeId = toLong(row.get("id"));
            Long sourceTypeId = toLong(row.get("sourceTypeId"));
            if (toolTypeId == null) {
                continue;
            }
            ToolType tt = toolTypeRepository.findById(toolTypeId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "工具类型不存在：" + toolTypeId));
            if (sourceTypeId != null && !validTypeIds.contains(sourceTypeId)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工具「" + tt.getName() + "」映射的漏洞类型无效");
            }
            tt.setSourceTypeId(sourceTypeId);
            toolTypeRepository.save(tt);
        }
        return adminCatalog();
    }

    public static Optional<SourceType> resolveIn(List<SourceType> catalog, String raw, boolean enabledOnly) {
        String key = normalizeKey(raw);
        if (key.isEmpty() || catalog == null || catalog.isEmpty()) {
            return Optional.empty();
        }
        SourceType byCode = null;
        SourceType byName = null;
        for (SourceType st : catalog) {
            if (st == null) {
                continue;
            }
            if (enabledOnly && !Boolean.TRUE.equals(st.getEnabled())) {
                continue;
            }
            if (key.equals(normalizeKey(st.getCode()))) {
                byCode = prefer(byCode, st);
            } else if (key.equals(normalizeKey(st.getName()))) {
                byName = prefer(byName, st);
            }
        }
        if (byCode != null) {
            return Optional.of(byCode);
        }
        return Optional.ofNullable(byName);
    }

    public static String normalizeKey(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '　' || c == '-' || c == '_' || c == '/') {
                continue;
            }
            sb.append(c);
        }
        return sb.toString().toUpperCase(Locale.ROOT);
    }

    private static SourceType prefer(SourceType a, SourceType b) {
        if (a == null) {
            return b;
        }
        int sa = a.getSortOrder() == null ? 0 : a.getSortOrder();
        int sb = b.getSortOrder() == null ? 0 : b.getSortOrder();
        if (sa != sb) {
            return sa < sb ? a : b;
        }
        long ia = a.getId() == null ? 0L : a.getId();
        long ib = b.getId() == null ? 0L : b.getId();
        return ia <= ib ? a : b;
    }

    private Map<String, Object> toView(SourceType st) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", st.getId());
        m.put("code", st.getCode());
        m.put("name", st.getName());
        m.put("sortOrder", st.getSortOrder());
        m.put("enabled", Boolean.TRUE.equals(st.getEnabled()));
        m.put("builtIn", Boolean.TRUE.equals(st.getBuiltIn()));
        return m;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> asMapList(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : list) {
            if (o instanceof Map<?, ?> m) {
                out.add((Map<String, Object>) m);
            }
        }
        return out;
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static String upper(String s) {
        return s == null ? null : s.toUpperCase(Locale.ROOT);
    }

    private static Long toLong(Object o) {
        if (o == null || String.valueOf(o).isBlank()) {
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

    private static Integer toInt(Object o) {
        if (o == null || String.valueOf(o).isBlank()) {
            return null;
        }
        if (o instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
