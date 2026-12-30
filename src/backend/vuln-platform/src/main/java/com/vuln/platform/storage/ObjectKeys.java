package com.vuln.platform.storage;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.Set;

/** 对象键必须是相对路径，且只能落在这一期迁走的五类目录。 */
public final class ObjectKeys {

    private static final Set<String> PREFIXES = Set.of(
            "export-reports",
            "work-order-checklists",
            "work-order-attachments",
            "whitelist-attachments",
            "logo");

    private ObjectKeys() {
    }

    public static String requireSafe(String key) {
        if (key == null || key.isBlank()) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "文件路径非法");
        }
        String normalized = key.replace('\\', '/').trim();
        if (normalized.startsWith("/") || normalized.contains("..") || normalized.contains("//")) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "文件路径非法");
        }
        int slash = normalized.indexOf('/');
        String prefix = slash < 0 ? normalized : normalized.substring(0, slash);
        if (!PREFIXES.contains(prefix)) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "文件路径非法");
        }
        return normalized;
    }

    public static boolean allowedPrefix(String name) {
        return name != null && PREFIXES.contains(name);
    }
}
