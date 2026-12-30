package com.vuln.platform.service;

import java.util.*;

/**
 * 权限目录：模块 → 页面 → 按钮。code 存入 role_menu.menu_code。
 */
public final class PermissionCatalog {

    private PermissionCatalog() {
    }

    public record Node(String code, String label, String type, List<Node> children) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", code);
            m.put("label", label);
            m.put("type", type);
            if (children != null && !children.isEmpty()) {
                m.put("children", children.stream().map(Node::toMap).toList());
            }
            return m;
        }
    }

    private static Node module(String code, String label, Node... children) {
        return new Node(code, label, "module", List.of(children));
    }

    private static Node page(String code, String label, Node... children) {
        return new Node(code, label, "page", children.length == 0 ? List.of() : List.of(children));
    }

    private static Node btn(String code, String label) {
        return new Node(code, label, "button", List.of());
    }

    public static final List<Node> TREE = List.of(
            module("mod.posture", "漏洞态势",
                    page("workbench.posture", "漏洞态势")),
            module("mod.vuln", "漏洞中心",
                    page("vuln.list", "漏洞列表",
                            btn("vuln.list.create", "录入漏洞"),
                            btn("vuln.list.import", "Excel导入"),
                            btn("vuln.list.launch", "批量发起处置"),
                            btn("vuln.list.edit", "修改信息"),
                            btn("vuln.list.batch", "批量处置"),
                            btn("vuln.list.disposition", "行内改状态"),
                            btn("vuln.list.forceDisposition", "强制改状态（绕过工单）"),
                            btn("vuln.list.delete", "删除漏洞"),
                            btn("vuln.list.baseline", "加入基线"),
                            btn("vuln.list.whitelist", "加白"),
                            btn("vuln.list.export", "生成漏洞报告")),
                    page("vuln.entry", "录入漏洞页",
                            btn("vuln.entry.save", "保存入库")),
                    page("vuln.detail", "漏洞详情",
                            btn("vuln.detail.edit", "修改信息"),
                            btn("vuln.detail.disposition", "改状态"),
                            btn("vuln.detail.forceDisposition", "强制改状态（绕过工单）"),
                            btn("vuln.detail.delete", "删除漏洞"),
                            btn("vuln.detail.baseline", "加入基线"),
                            btn("vuln.detail.whitelist", "加白")),
                    page("vuln.baseline", "漏洞基线",
                            btn("vuln.baseline.view", "查看"),
                            btn("vuln.baseline.manage", "维护基线")),
                    page("vuln.whitelist", "漏洞白名单",
                            btn("vuln.whitelist.view", "查看"),
                            btn("vuln.whitelist.manage", "维护加白"),
                            btn("vuln.whitelist.permanent", "永久加白")),
                    page("vuln.regulatory", "监管漏洞",
                            btn("vuln.regulatory.manage", "维护台账"),
                            btn("vuln.regulatory.export", "生成监管报告")),
                    page("vuln.campaign", "漏洞战役",
                            btn("vuln.campaign.manage", "维护战役")),
                    page("discovery.tasks", "任务列表",
                            btn("discovery.tasks.sync", "发起检测任务"),
                            btn("discovery.tasks.edit", "编辑任务"),
                            btn("discovery.tasks.delete", "删除任务"),
                            btn("discovery.tasks.baseline", "加入安全基线"),
                            btn("discovery.tasks.pull", "拉取同步"),
                            btn("discovery.tasks.export", "导出扫描报告")),
                    page("discovery.compare", "扫描对比",
                            btn("discovery.compare.run", "执行对比")),
                    page("discovery.gate", "任务门禁",
                            btn("discovery.gate.manage", "维护策略")),
                    page("vuln.report", "报告中心")),
            module("mod.workorder", "工单中心",
                    page("vuln.todo", "我的待办"),
                    page("vuln.workorder", "工单办理"),
                    page("notify.inbox", "消息")),
            module("mod.asset", "资产库",
                    page("asset.projects", "项目资产",
                            btn("asset.projects.create", "新建"),
                            btn("asset.projects.edit", "编辑"),
                            btn("asset.projects.import", "Excel导入")),
                    page("asset.app-systems", "应用系统",
                            btn("asset.app-systems.create", "新建"),
                            btn("asset.app-systems.edit", "编辑"),
                            btn("asset.app-systems.import", "Excel导入"),
                            btn("asset.app-systems.versions", "版本维护")),
                    page("asset.app-subsystems", "系统模块",
                            btn("asset.app-subsystems.create", "新建"),
                            btn("asset.app-subsystems.edit", "编辑"),
                            btn("asset.app-subsystems.import", "Excel导入"),
                            btn("asset.app-subsystems.versions", "版本维护")),
                    page("asset.repos", "仓库地址管理",
                            btn("asset.repos.edit", "编辑"),
                            btn("asset.repos.import", "Excel导入"))),
            module("mod.profile", "漏洞画像",
                    page("profile.security", "漏洞画像",
                            btn("profile.security.query", "查询"))),
            module("mod.system", "系统管理",
                    page("system.org", "组织架构",
                            btn("system.org.create", "新建"),
                            btn("system.org.edit", "编辑"),
                            btn("system.org.delete", "删除"),
                            btn("system.org.import", "Excel导入")),
                    page("system.users", "人员维护",
                            btn("system.users.create", "新建"),
                            btn("system.users.edit", "编辑"),
                            btn("system.users.status", "启停状态"),
                            btn("system.users.resetPassword", "重置密码"),
                            btn("system.users.import", "Excel导入"),
                            btn("system.users.queryKeys", "查看调用密钥"),
                            btn("system.users.queryKeys.issue", "发密钥"),
                            btn("system.users.queryKeys.disable", "停用密钥"),
                            btn("system.users.integrations", "对接系统")),
                    page("system.roles", "角色权限",
                            btn("system.roles.create", "新建角色"),
                            btn("system.roles.edit", "修改角色"),
                            btn("system.roles.delete", "删除角色"),
                            btn("system.roles.config", "保存配置")),
                    page("system.logs", "日志管理",
                            btn("system.logs.query", "查询日志"),
                            btn("system.logs.download", "下载运维日志")),
                    page("system.config", "系统信息配置",
                            btn("system.config.editProduct", "修改产品信息"),
                            btn("system.config.uploadLogo", "上传Logo"),
                            btn("system.config.license", "导入授权")),
                    page("system.ai-config", "大模型配置",
                            btn("system.ai-config.edit", "保存配置与提示词")),
                    page("system.vuln-config", "漏洞信息配置",
                            btn("system.vuln-config.dedupRule", "漏洞防重复规则"),
                            btn("system.vuln-config.statsRefresh", "统计刷新")),
                    page("system.field-catalog", "漏洞字段目录",
                            btn("system.field-catalog.edit", "编辑字段")),
                    page("system.vuln-tags", "漏洞标签"),
                    // 平台更新包入口暂时隐藏；恢复时取消注释
                    // page("system.update", "平台更新",
                    //         btn("system.update.upload", "上传更新包"),
                    //         btn("system.update.apply", "应用更新")),
                    page("system.password-policy", "密码策略管理",
                            btn("system.password-policy.edit", "保存策略")),
                    page("system.notifications", "消息通知",
                            btn("system.notifications.edit", "编辑事件文案")),
                    page("discovery.tools", "工具实例",
                            btn("discovery.tools.edit", "编辑实例"),
                            btn("discovery.tools.test", "连接测试"),
                            btn("discovery.tools.import", "导入报告")),
                    page("discovery.cleansing", "清洗映射配置",
                            btn("discovery.cleansing.edit", "编辑映射")),
                    page("discovery.sync", "工具同步",
                            btn("discovery.sync.run", "拉取并入库")),
                    page("system.workflows", "流程管理",
                            btn("system.workflows.create", "新建流程"),
                            btn("system.workflows.edit", "编辑流程"),
                            btn("system.workflows.delete", "删除流程"),
                            btn("system.workflows.publish", "发布版本"),
                            btn("system.workflows.rules", "绑定规则")),
                    page("system.account", "账号与改密",
                            btn("system.account.password", "修改密码")))
    );

    /** 旧版粗粒度编码 → 新版叶子编码（页面+按钮） */
    private static final Map<String, List<String>> LEGACY_EXPAND = Map.of(
            "vuln", codesUnder("mod.vuln"),
            "discovery", List.of(
                    "discovery.tasks", "discovery.tasks.sync", "discovery.tasks.edit", "discovery.tasks.delete",
                    "discovery.tasks.baseline", "discovery.tasks.pull",
                    "discovery.compare", "discovery.compare.run",
                    "discovery.gate", "discovery.gate.manage",
                    "discovery.sync", "discovery.sync.run",
                    "discovery.tools", "discovery.tools.edit", "discovery.tools.test", "discovery.tools.import",
                    "discovery.cleansing", "discovery.cleansing.edit"),
            "profile", codesUnder("mod.profile"),
            "system", codesUnder("mod.system"),
            "asset.projects", codesUnderPage("asset.projects"),
            "asset.app-systems", codesUnderPage("asset.app-systems"),
            "asset.app-subsystems", codesUnderPage("asset.app-subsystems")
    );

    public static List<Map<String, Object>> treeAsMaps() {
        return TREE.stream().map(Node::toMap).toList();
    }

    public static Set<String> allCodes() {
        Set<String> set = new LinkedHashSet<>();
        collect(TREE, set, true);
        return set;
    }

    /** 仅页面与按钮（配置勾选存这些；模块仅作展示分组） */
    public static Set<String> selectableCodes() {
        Set<String> set = new LinkedHashSet<>();
        for (Node mod : TREE) {
            collect(mod.children(), set, false);
        }
        return set;
    }

    public static List<String> allSelectableSorted() {
        return selectableCodes().stream().sorted().toList();
    }

    public static List<String> expandLegacy(Collection<String> raw) {
        Set<String> out = new LinkedHashSet<>();
        Set<String> selectable = selectableCodes();
        for (String code : raw) {
            if (code == null || code.isBlank()) continue;
            String c = code.trim();
            if (selectable.contains(c)) {
                out.add(c);
                continue;
            }
            List<String> expanded = LEGACY_EXPAND.get(c);
            if (expanded != null) {
                out.addAll(expanded);
            }
        }
        return out.stream().sorted().toList();
    }

    private static List<String> codesUnder(String moduleCode) {
        for (Node mod : TREE) {
            if (mod.code().equals(moduleCode)) {
                Set<String> set = new LinkedHashSet<>();
                collect(mod.children(), set, false);
                return set.stream().sorted().toList();
            }
        }
        return List.of();
    }

    private static List<String> codesUnderPage(String pageCode) {
        for (Node mod : TREE) {
            for (Node page : mod.children()) {
                if (page.code().equals(pageCode)) {
                    Set<String> set = new LinkedHashSet<>();
                    set.add(page.code());
                    collect(page.children(), set, false);
                    return set.stream().sorted().toList();
                }
            }
        }
        return List.of();
    }

    private static void collect(List<Node> nodes, Set<String> out, boolean includeModule) {
        if (nodes == null) return;
        for (Node n : nodes) {
            if (includeModule || !"module".equals(n.type())) {
                out.add(n.code());
            }
            collect(n.children(), out, includeModule);
        }
    }
}
