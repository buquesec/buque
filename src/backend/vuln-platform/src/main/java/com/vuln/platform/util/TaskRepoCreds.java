package com.vuln.platform.util;

import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.ToolInstance;

import java.util.Map;

/**
 * 任务仓库凭据：仅当用户填写了与工具实例不同的账号/密码时才落库。
 */
public final class TaskRepoCreds {

    private TaskRepoCreds() {
    }

    /**
     * @param keepPasswordIfMasked 编辑保存时密码为 ****** 表示未改；若库中仍是实例密码则清掉
     */
    public static void applyUserOverride(ScanTask task, ToolInstance instance,
                                         String username, String password,
                                         boolean keepPasswordIfMasked) {
        String instUser = instanceValue(instance, "repoUsername", "repoUser");
        String instPass = instanceValue(instance, "repoPassword");

        if (blankOrMasked(username) || same(username, instUser)) {
            task.setRepoUsername(null);
        } else {
            task.setRepoUsername(username.trim());
        }

        if (password == null || password.isBlank()) {
            task.setRepoPassword(null);
            return;
        }
        if ("******".equals(password.trim())) {
            if (!keepPasswordIfMasked || same(task.getRepoPassword(), instPass)) {
                task.setRepoPassword(null);
            }
            return;
        }
        if (same(password, instPass)) {
            task.setRepoPassword(null);
        } else {
            task.setRepoPassword(password.trim());
        }
    }

    private static String instanceValue(ToolInstance instance, String... keys) {
        if (instance == null || instance.getAuthConfig() == null) {
            return null;
        }
        Map<String, Object> auth = instance.getAuthConfig();
        for (String k : keys) {
            Object v = auth.get(k);
            if (v == null) {
                continue;
            }
            String s = String.valueOf(v).trim();
            if (!s.isEmpty() && !"******".equals(s)) {
                return s;
            }
        }
        return null;
    }

    private static boolean blankOrMasked(String v) {
        return v == null || v.isBlank() || "******".equals(v.trim());
    }

    private static boolean same(String a, String b) {
        String x = a == null ? "" : a.trim();
        String y = b == null ? "" : b.trim();
        return x.equals(y);
    }
}
