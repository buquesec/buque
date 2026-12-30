package com.vuln.platform.service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** 监管台账枚举与展示文案。 */
public final class RegulatoryCatalog {

    private RegulatoryCatalog() {
    }

    public static final Set<String> AGENCIES = Set.of(
            "PBOC", "NFRA", "CAC", "MIIT", "MPS", "SUPERIOR", "OTHER");
    public static final Set<String> SOURCE_TYPES = Set.of(
            "TWO_HIGH_ONE_WEAK", "NOTICE", "SPECIAL_CHECK", "ONSITE", "SELF_CHECK", "OTHER");
    public static final Set<String> SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
    public static final Set<String> STATUSES = Set.of("ACTIVE", "REVOKED", "SUPERSEDED");
    public static final Set<String> MATCH_TYPES = Set.of(
            "CVE", "VENDOR", "CNVD", "CNNVD", "COMPONENT", "VERSION", "MANUAL");

    private static final Map<String, String> AGENCY_LABELS = labels(
            "PBOC", "人行",
            "NFRA", "金监总局",
            "CAC", "网信办",
            "MIIT", "工信部",
            "MPS", "公安",
            "SUPERIOR", "上级行/省联社",
            "OTHER", "其他");
    private static final Map<String, String> SOURCE_LABELS = labels(
            "TWO_HIGH_ONE_WEAK", "两高一弱",
            "NOTICE", "监管通报",
            "SPECIAL_CHECK", "专项排查",
            "ONSITE", "现场检查",
            "SELF_CHECK", "自查整改",
            "OTHER", "其他");
    private static final Map<String, String> SEVERITY_LABELS = labels(
            "CRITICAL", "超危",
            "HIGH", "高危",
            "MEDIUM", "中危",
            "LOW", "低危");
    private static final Map<String, String> STATUS_LABELS = labels(
            "ACTIVE", "生效",
            "REVOKED", "已废止",
            "SUPERSEDED", "已替代");
    private static final Map<String, String> MATCH_LABELS = labels(
            "CVE", "CVE",
            "VENDOR", "厂商编号",
            "CNVD", "CNVD",
            "CNNVD", "CNNVD",
            "COMPONENT", "影响组件",
            "VERSION", "版本范围",
            "MANUAL", "手工关联");

    public static String agencyLabel(String code) {
        return label(AGENCY_LABELS, code);
    }

    public static String sourceLabel(String code) {
        return label(SOURCE_LABELS, code);
    }

    public static String severityLabel(String code) {
        return label(SEVERITY_LABELS, code);
    }

    public static String statusLabel(String code) {
        return label(STATUS_LABELS, code);
    }

    public static String matchLabel(String code) {
        return label(MATCH_LABELS, code);
    }

    public static String resolveAgency(String raw) {
        return resolveCode(AGENCIES, AGENCY_LABELS, raw);
    }

    public static String resolveSourceType(String raw) {
        return resolveCode(SOURCE_TYPES, SOURCE_LABELS, raw);
    }

    public static String resolveSeverity(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String t = raw.trim();
        if ("严重".equals(t) || "超危".equals(t)) {
            return "CRITICAL";
        }
        return resolveCode(SEVERITIES, SEVERITY_LABELS, t);
    }

    public static String resolveStatus(String raw) {
        return resolveCode(STATUSES, STATUS_LABELS, raw);
    }

    private static String resolveCode(Set<String> codes, Map<String, String> labels, String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String t = raw.trim();
        String upper = t.toUpperCase(Locale.ROOT);
        if (codes.contains(upper)) {
            return upper;
        }
        for (Map.Entry<String, String> e : labels.entrySet()) {
            if (e.getValue().equals(t) || e.getValue().equalsIgnoreCase(t)) {
                return e.getKey();
            }
        }
        return null;
    }

    public static List<Map<String, String>> agencyOptions() {
        return options(AGENCY_LABELS);
    }

    public static List<Map<String, String>> sourceOptions() {
        return options(SOURCE_LABELS);
    }

    public static List<Map<String, String>> severityOptions() {
        return options(SEVERITY_LABELS);
    }

    public static List<Map<String, String>> statusOptions() {
        return options(STATUS_LABELS);
    }

    private static String label(Map<String, String> map, String code) {
        if (code == null || code.isBlank()) {
            return null;
        }
        return map.getOrDefault(code, code);
    }

    private static List<Map<String, String>> options(Map<String, String> map) {
        return map.entrySet().stream()
                .map(e -> Map.of("value", e.getKey(), "label", e.getValue()))
                .toList();
    }

    private static Map<String, String> labels(String... kv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return Map.copyOf(m);
    }
}
