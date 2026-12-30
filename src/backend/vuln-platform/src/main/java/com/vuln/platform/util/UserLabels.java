package com.vuln.platform.util;

import com.vuln.platform.domain.SysUser;

/**
 * 人员姓名统一展示：显示名（登录名）。
 */
public final class UserLabels {

    private UserLabels() {
    }

    public static String format(SysUser user) {
        if (user == null) {
            return null;
        }
        return format(user.getDisplayName(), user.getUsername());
    }

    public static String format(String displayName, String username) {
        String name = blankToNull(displayName);
        String login = blankToNull(username);
        if (name != null && login != null) {
            return name + "（" + login + "）";
        }
        if (name != null) {
            return name;
        }
        if (login != null) {
            return login;
        }
        return null;
    }

    public static String formatOrId(SysUser user, Long userId) {
        String label = format(user);
        if (label != null) {
            return label;
        }
        return userId == null ? null : "#" + userId;
    }

    private static String blankToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }
}
