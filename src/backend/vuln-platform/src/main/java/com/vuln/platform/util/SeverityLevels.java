package com.vuln.platform.util;

import java.util.List;
import java.util.Locale;

/**
 * 平台严重级别统一为 CRITICAL / HIGH / MEDIUM / LOW。
 */
public final class SeverityLevels {

    private SeverityLevels() {
    }

    /** @return 标准码；无法识别时返回大写原文（可能仍非标准） */
    public static String normalize(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String v = raw.trim();
        String upper = v.toUpperCase(Locale.ROOT);
        return switch (upper) {
            case "CRITICAL", "BLOCKER", "严重", "超危" -> "CRITICAL";
            case "HIGH", "MAJOR", "高危", "高" -> "HIGH";
            case "MEDIUM", "MINOR", "中危", "中" -> "MEDIUM";
            case "LOW", "INFO", "低危", "低" -> "LOW";
            default -> upper;
        };
    }

    /** 库里同时存在英文码和历史中文，筛选时都要算进同一个级别。 */
    public static List<String> storedForms(String raw) {
        String canonical = normalize(raw);
        if (canonical == null) {
            return List.of();
        }
        return switch (canonical) {
            case "CRITICAL" -> List.of("CRITICAL", "BLOCKER", "严重", "超危");
            case "HIGH" -> List.of("HIGH", "MAJOR", "高危", "高");
            case "MEDIUM" -> List.of("MEDIUM", "MINOR", "中危", "中");
            case "LOW" -> List.of("LOW", "INFO", "低危", "低");
            default -> List.of(canonical);
        };
    }

    public static List<String> highPlusForms() {
        return List.of("CRITICAL", "BLOCKER", "严重", "超危", "HIGH", "MAJOR", "高危", "高");
    }

    /** 列表筛选：仅返回标准码，无法识别则原样（交由等值匹配） */
    public static String normalizeFilter(String raw) {
        String n = normalize(raw);
        if (n == null) {
            return null;
        }
        return switch (n) {
            case "CRITICAL", "HIGH", "MEDIUM", "LOW" -> n;
            default -> n;
        };
    }
}
