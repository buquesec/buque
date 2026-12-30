package com.vuln.platform.service;

import java.util.Locale;

/** 统计刷新页只写失败原因。库报错里的语句不给页面。 */
public final class StatsPageError {

    private StatsPageError() {
    }

    public static String forPage(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String text = raw.trim();
        if (!containsSql(text)) {
            return text;
        }
        String reason = errorClause(text);
        if (reason == null) {
            return "这一轮没算完";
        }
        String lower = reason.toLowerCase(Locale.ROOT);
        if (lower.contains("duplicate key") && lower.contains("vuln_list_page_start")) {
            return "页起点没写上。第 1 页已经有记录。";
        }
        if (lower.contains("duplicate key")) {
            return "这一轮没算完。库里已有相同记录。";
        }
        return "这一轮没算完";
    }

    private static boolean containsSql(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("executing sql")
                || lower.contains("select ")
                || lower.contains("insert ")
                || lower.contains("delete ")
                || lower.contains("with ");
    }

    private static String errorClause(String text) {
        int at = text.toUpperCase(Locale.ROOT).indexOf("ERROR:");
        if (at < 0) {
            return null;
        }
        String reason = text.substring(at + "ERROR:".length()).trim();
        int cut = reason.indexOf("] [");
        if (cut > 0) {
            reason = reason.substring(0, cut);
        }
        if (reason.endsWith("]")) {
            reason = reason.substring(0, reason.length() - 1).trim();
        }
        return reason.isBlank() ? null : reason;
    }
}
