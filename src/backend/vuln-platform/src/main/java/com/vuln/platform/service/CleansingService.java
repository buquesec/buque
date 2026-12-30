package com.vuln.platform.service;

import com.vuln.platform.domain.MappingRule;
import com.vuln.platform.repository.MappingRuleRepository;
import com.vuln.platform.web.dto.NormalizedFindingDto;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class CleansingService {

    private final MappingRuleRepository mappingRuleRepository;

    public NormalizedFindingDto cleanse(Long profileId, String toolInstanceCode, Map<String, Object> payload) {
        List<MappingRule> rules = mappingRuleRepository.findByProfileIdOrderBySortOrderAsc(profileId);
        NormalizedFindingDto.NormalizedFindingDtoBuilder builder = NormalizedFindingDto.builder()
                .toolInstanceId(toolInstanceCode);
        Map<String, Object> custom = new LinkedHashMap<>();

        for (MappingRule rule : rules) {
            Object raw = resolvePath(payload, rule.getSourcePath());
            if (isBlank(raw)) {
                if (Boolean.TRUE.equals(rule.getRequiredFlag())) {
                    throw new IllegalArgumentException("required field missing: " + rule.getSourcePath());
                }
                continue;
            }
            Object value = transform(raw, rule.getTransform(), rule.getTransformConfig());
            if (isBlank(value)) {
                if (Boolean.TRUE.equals(rule.getRequiredFlag())) {
                    throw new IllegalArgumentException("required field empty after transform: " + rule.getSourcePath());
                }
                continue;
            }
            applyTarget(builder, custom, rule.getTargetField(), value);
        }
        if (!custom.isEmpty()) {
            builder.customFields(custom);
        }
        return builder.build();
    }

    /**
     * 支持 a.b.c、a.0.b、a[].b（数组元素取子路径后得到列表）。
     */
    @SuppressWarnings("unchecked")
    static Object resolvePath(Object root, String path) {
        if (root == null || path == null || path.isBlank()) {
            return null;
        }
        String[] parts = path.split("\\.");
        Object cur = root;
        for (int i = 0; i < parts.length; i++) {
            if (cur == null) {
                return null;
            }
            String part = parts[i].trim();
            if (part.isEmpty()) {
                continue;
            }
            if (part.endsWith("[]")) {
                String key = part.substring(0, part.length() - 2);
                Object arr = getChild(cur, key);
                if (!(arr instanceof Collection<?> col)) {
                    return null;
                }
                String rest = joinRest(parts, i + 1);
                if (rest.isEmpty()) {
                    return new ArrayList<>(col);
                }
                List<Object> out = new ArrayList<>();
                for (Object el : col) {
                    Object v = resolvePath(el, rest);
                    if (v instanceof Collection<?> nested) {
                        out.addAll(nested);
                    } else if (v != null) {
                        out.add(v);
                    }
                }
                return out;
            }
            cur = getChild(cur, part);
        }
        return cur;
    }

    private static String joinRest(String[] parts, int from) {
        if (from >= parts.length) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < parts.length; i++) {
            if (i > from) {
                sb.append('.');
            }
            sb.append(parts[i]);
        }
        return sb.toString();
    }

    private static Object getChild(Object cur, String key) {
        if (cur instanceof Map<?, ?> map) {
            if (map.containsKey(key)) {
                return map.get(key);
            }
            // 数字下标访问 List 时，父级已是 list
            return null;
        }
        if (cur instanceof List<?> list) {
            try {
                int idx = Integer.parseInt(key);
                if (idx >= 0 && idx < list.size()) {
                    return list.get(idx);
                }
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private Object transform(Object raw, String transform, Map<String, Object> config) {
        if (transform == null || transform.isBlank()) {
            return raw;
        }
        String t = transform.trim().toUpperCase(Locale.ROOT);
        Map<String, Object> cfg = config == null ? Map.of() : config;
        return switch (t) {
            case "SEVERITY_UPPER" -> {
                String up = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
                yield com.vuln.platform.util.SeverityLevels.normalize(up);
            }
            case "TO_LONG" -> Long.parseLong(String.valueOf(raw).trim());
            case "TRIM" -> String.valueOf(raw).trim();
            case "VALUE_MAP" -> applyValueMap(raw, cfg);
            case "ARRAY_MAP" -> applyArrayMap(raw, cfg);
            default -> raw;
        };
    }

    private Object applyValueMap(Object raw, Map<String, Object> cfg) {
        Map<String, String> map = stringMap(cfg.get("map"));
        boolean ci = bool(cfg.get("caseInsensitive"), true);
        String key = String.valueOf(raw).trim();
        String mapped = lookup(map, key, ci);
        if (mapped != null) {
            return mapped;
        }
        if (cfg.containsKey("default")) {
            Object d = cfg.get("default");
            return d == null ? null : String.valueOf(d);
        }
        return key;
    }

    @SuppressWarnings("unchecked")
    private Object applyArrayMap(Object raw, Map<String, Object> cfg) {
        List<Object> elements = new ArrayList<>();
        if (raw instanceof Collection<?> col) {
            elements.addAll(col);
        } else if (raw != null && !String.valueOf(raw).isBlank()) {
            // 兼容逗号分隔字符串
            for (String p : String.valueOf(raw).split("\\s*,\\s*")) {
                if (!p.isBlank()) {
                    elements.add(p);
                }
            }
        }
        String elementPath = str(cfg.get("elementPath"));
        Map<String, String> map = stringMap(cfg.get("map"));
        boolean ci = bool(cfg.get("caseInsensitive"), true);
        boolean keepUnmapped = bool(cfg.get("keepUnmapped"), true);
        String defaultVal = cfg.containsKey("default") && cfg.get("default") != null
                ? String.valueOf(cfg.get("default")) : null;

        List<String> out = new ArrayList<>();
        for (Object el : elements) {
            Object v = el;
            if (elementPath != null && !elementPath.isBlank()) {
                v = resolvePath(el, elementPath);
            }
            if (isBlank(v)) {
                continue;
            }
            if (v instanceof Collection<?> nested) {
                for (Object n : nested) {
                    mapOne(out, n, map, ci, keepUnmapped, defaultVal);
                }
            } else {
                mapOne(out, v, map, ci, keepUnmapped, defaultVal);
            }
        }
        return out;
    }

    private void mapOne(List<String> out, Object v, Map<String, String> map,
                        boolean ci, boolean keepUnmapped, String defaultVal) {
        String key = String.valueOf(v).trim();
        String mapped = lookup(map, key, ci);
        if (mapped != null) {
            out.add(mapped);
        } else if (defaultVal != null) {
            out.add(defaultVal);
        } else if (keepUnmapped) {
            out.add(key);
        }
    }

    private static String lookup(Map<String, String> map, String key, boolean ci) {
        if (map.containsKey(key)) {
            return map.get(key);
        }
        if (ci) {
            for (Map.Entry<String, String> e : map.entrySet()) {
                if (e.getKey() != null && e.getKey().equalsIgnoreCase(key)) {
                    return e.getValue();
                }
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> stringMap(Object o) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!(o instanceof Map<?, ?> m)) {
            return out;
        }
        m.forEach((k, v) -> {
            if (k != null && v != null) {
                out.put(String.valueOf(k), String.valueOf(v));
            }
        });
        return out;
    }

    private void applyTarget(NormalizedFindingDto.NormalizedFindingDtoBuilder builder,
                             Map<String, Object> custom,
                             String target,
                             Object value) {
        if (value instanceof Collection<?> col && !isScalarTarget(target)) {
            custom.put(target, new ArrayList<>(col));
            return;
        }
        if (value instanceof Collection<?> col && isScalarTarget(target)) {
            // 标量目标：数组取首个或逗号拼接
            List<Object> list = new ArrayList<>(col);
            if (list.isEmpty()) {
                return;
            }
            value = list.size() == 1 ? list.get(0) : String.join(",", list.stream().map(String::valueOf).toList());
        }
        switch (target) {
            case "externalId" -> builder.externalId(String.valueOf(value));
            case "title" -> builder.title(String.valueOf(value));
            case "severityLevel" -> builder.severityLevel(String.valueOf(value));
            case "vendorVulnId" -> builder.vendorVulnId(String.valueOf(value));
            case "location" -> builder.location(String.valueOf(value));
            case "vulnType" -> builder.vulnType(String.valueOf(value));
            case "sourceTypeCode" -> builder.sourceTypeCode(String.valueOf(value));
            case "cveId" -> builder.cveId(String.valueOf(value));
            case "fingerprint" -> builder.fingerprint(String.valueOf(value));
            case "projectAssetId" -> builder.projectAssetId(toLong(value));
            case "appSystemId" -> builder.appSystemId(toLong(value));
            case "appSubsystemId" -> builder.appSubsystemId(toLong(value));
            case "description" -> builder.description(String.valueOf(value));
            case "remediation" -> builder.remediation(String.valueOf(value));
            case "cweId" -> builder.cweId(String.valueOf(value));
            case "cvssScore" -> builder.cvssScore(toDecimal(value));
            case "componentName" -> builder.componentName(String.valueOf(value));
            case "affectedVersionRange" -> builder.affectedVersionRange(String.valueOf(value));
            case "fixedVersion" -> builder.fixedVersion(String.valueOf(value));
            case "ghsaId" -> builder.ghsaId(String.valueOf(value));
            case "affectedComponent" -> builder.affectedComponent(String.valueOf(value));
            case "customFields" -> {
                if (value instanceof Map<?, ?> m) {
                    m.forEach((k, v) -> custom.put(String.valueOf(k), v));
                }
            }
            default -> custom.put(target, value);
        }
    }

    private static boolean isScalarTarget(String target) {
        return switch (target) {
            case "externalId", "title", "severityLevel", "vendorVulnId", "location", "vulnType",
                 "sourceTypeCode",
                 "cveId", "fingerprint", "projectAssetId", "appSystemId", "appSubsystemId",
                 "description", "remediation", "cweId", "cvssScore",
                 "componentName", "affectedVersionRange", "fixedVersion",
                 "ghsaId", "affectedComponent" -> true;
            default -> false;
        };
    }

    private static java.math.BigDecimal toDecimal(Object value) {
        if (value instanceof java.math.BigDecimal d) {
            return d;
        }
        if (value instanceof Number n) {
            return java.math.BigDecimal.valueOf(n.doubleValue());
        }
        return new java.math.BigDecimal(String.valueOf(value).trim());
    }

    private static Long toLong(Object value) {
        if (value instanceof Number n) {
            return n.longValue();
        }
        return Long.parseLong(String.valueOf(value).trim());
    }

    private static boolean isBlank(Object o) {
        if (o == null) {
            return true;
        }
        if (o instanceof Collection<?> c) {
            return c.isEmpty();
        }
        if (o instanceof Map<?, ?> m) {
            return m.isEmpty();
        }
        return String.valueOf(o).isBlank();
    }

    private static boolean bool(Object o, boolean def) {
        if (o == null) {
            return def;
        }
        if (o instanceof Boolean b) {
            return b;
        }
        return "true".equalsIgnoreCase(String.valueOf(o));
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }
}
