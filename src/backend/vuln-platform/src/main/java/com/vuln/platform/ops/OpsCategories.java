package com.vuln.platform.ops;

import java.util.Map;

/** 运维日志类别。目录名稳定，页面显示中文。 */
public final class OpsCategories {

    public static final String TOOL = "tool";
    public static final String IMPORT = "import";
    public static final String EXPORT = "export";
    public static final String QUERY = "query";
    public static final String VULN = "vuln";
    public static final String ASSET = "asset";
    public static final String WORKORDER = "workorder";
    public static final String AI = "ai";
    public static final String AUTH = "auth";
    public static final String SYSTEM = "system";
    public static final String TOOL_WIRE = "tool-wire";

    private static final Map<String, String> LABELS = Map.ofEntries(
            Map.entry(TOOL, "工具对接"),
            Map.entry(IMPORT, "数据导入"),
            Map.entry(EXPORT, "查询导出"),
            Map.entry(QUERY, "条件查询"),
            Map.entry(VULN, "漏洞处置"),
            Map.entry(ASSET, "资产维护"),
            Map.entry(WORKORDER, "工单流转"),
            Map.entry(AI, "大模型"),
            Map.entry(AUTH, "登录认证"),
            Map.entry(SYSTEM, "系统配置"),
            Map.entry(TOOL_WIRE, "工具报文"));

    private OpsCategories() {
    }

    public static boolean allowed(String category) {
        return LABELS.containsKey(category);
    }

    public static String label(String category) {
        return LABELS.getOrDefault(category, category);
    }
}
