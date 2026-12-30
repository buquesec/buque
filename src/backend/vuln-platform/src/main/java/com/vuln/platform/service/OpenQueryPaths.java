package com.vuln.platform.service;

import java.util.regex.Pattern;

/** 开放查询只放行这四条 GET。不要用 /api/v1/open 前缀整段放开。 */
public final class OpenQueryPaths {

    private static final Pattern PROJECT =
            Pattern.compile("^/api/v1/open/projects/[^/]+/vulnerabilities$");
    private static final Pattern APP_SYSTEM =
            Pattern.compile("^/api/v1/open/app-systems/[^/]+/vulnerabilities$");
    private static final Pattern APP_SUBSYSTEM =
            Pattern.compile("^/api/v1/open/app-subsystems/[^/]+/vulnerabilities$");
    private static final Pattern DETAIL =
            Pattern.compile("^/api/v1/open/vulnerabilities/(?!batch$)[^/]+$");

    private OpenQueryPaths() {
    }

    public static boolean isOpenQueryGet(String method, String path) {
        if (method == null || path == null || !"GET".equalsIgnoreCase(method)) {
            return false;
        }
        return PROJECT.matcher(path).matches()
                || APP_SYSTEM.matcher(path).matches()
                || APP_SUBSYSTEM.matcher(path).matches()
                || DETAIL.matcher(path).matches();
    }
}
