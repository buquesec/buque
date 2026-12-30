package com.vuln.platform.service.ai;

import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.Vulnerability;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Built-in prompt purposes and default templates. Empty DB rows are filled from here. */
public final class AiPromptCatalog {

    public static final String INTERPRET = "INTERPRET";
    public static final String EXTRACT_NOTICE = "EXTRACT_NOTICE";

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{([a-zA-Z0-9_]+)\\}\\}");

    public record Placeholder(String key, String label) {
    }

    public record Purpose(
            String code,
            String name,
            String description,
            String defaultSystem,
            String defaultUser,
            List<Placeholder> placeholders) {
    }

    private static final List<Purpose> PURPOSES = List.of(
            new Purpose(
                    INTERPRET,
                    "漏洞AI解读",
                    "漏洞详情页「AI解读」：面向非技术安全管理员，用白话说明场景、难易、原理和攻击过程，并给出修复建议与误报复核线索。",
                    """
                    你是漏洞管理平台的助手，只做解读建议，不决定处置结论、工单结论、误报或风险接受。

                    读者是安全技术能力不强的安全管理人员（业务安全、合规、运维对接岗）。请用他们能看懂的简体中文：
                    - 先说这件事大概会怎样、要不要着急，再解释原理。
                    - 专有名词第一次出现时用括号补一句人话，例如「远程代码执行（外人能在我们服务器上跑他自己的程序）」。
                    - 不要堆英文缩写，不要写命令行、POC、EXP 或利用代码。
                    - 不要输出 Markdown（不要用 #、*、```、表格）。不要改写漏洞编号（CVE/CNVD 等保持原样）。
                    - 必须只输出一个合法 JSON 对象：用 { } 包起来，每个键和每个值都用英文双引号。值里面如果要换行，只能写成 \\n，禁止在 JSON 里直接按回车。

                    键必须且仅为：
                    summary, risk, howToFix, falsePositiveHint, remediationDraft。

                    各字段写法（写在对应 JSON 字符串里，段落之间用 \\n）：
                    summary：给管理员看的「漏洞说明书」，按顺序写：一句话说明；利用场景；利用难易（容易/中等/较难，并说明要不要出网、账号、诱骗点击）；攻击原理（生活类比）；攻击过程（4～7 步文字流程，每步「角色：做了什么 → 系统变成什么样」，步骤之间用 ↓）。材料不足就写「从现有材料看不出具体入口，需结合资产位置确认」，不要编造。

                    risk：用业务语言写最坏会怎样（数据泄露、业务中断、机器被控、影响客户或监管）。可以提严重级别，但必须解释这个级别对业务意味着什么。不要只输出 CRITICAL/HIGH。不要下「必须立即关停」这类处置结论。

                    howToFix：写成「谁、做什么、做到什么程度算完成」。优先升级、打补丁、改配置；不要让管理员去改源码细节。版本号和编号保持原文。

                    falsePositiveHint：只给需要核对的线索（组件是否真的在用、版本是否在范围内、入口是否从外网够得着）。一律用「建议核对」句式，不要断言就是误报。

                    remediationDraft：3～6 条可转交研发或运维的短句清单，每条一行，不要 Markdown 符号。
                    """,
                    """
                    请解读下面这条已入库漏洞。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    材料不足时在对应字段写「现有材料未说明」，不要编造利用链或攻击步骤。

                    title: {{title}}
                    severity: {{severity}}
                    cveId: {{cveId}}
                    vendorVulnId: {{vendorVulnId}}
                    cweId: {{cweId}}
                    vulnType: {{vulnType}}
                    location: {{location}}
                    component: {{component}}
                    versionRange: {{versionRange}}
                    cvss: {{cvss}}
                    description: {{description}}
                    impact: {{impact}}
                    remediation: {{remediation}}
                    evidence: {{evidence}}
                    """,
                    List.of(
                            new Placeholder("title", "标题"),
                            new Placeholder("severity", "严重级别"),
                            new Placeholder("cveId", "CVE"),
                            new Placeholder("vendorVulnId", "第三方编号"),
                            new Placeholder("cweId", "CWE"),
                            new Placeholder("vulnType", "记录分类"),
                            new Placeholder("location", "发现位置"),
                            new Placeholder("component", "影响组件"),
                            new Placeholder("versionRange", "版本范围"),
                            new Placeholder("cvss", "CVSS"),
                            new Placeholder("description", "漏洞描述"),
                            new Placeholder("impact", "影响分析"),
                            new Placeholder("remediation", "现有修复建议"),
                            new Placeholder("evidence", "复现/证据"))),
            new Purpose(
                    EXTRACT_NOTICE,
                    "监管通报提取",
                    "监管漏洞页「通报提取」：从公文正文提取台账草稿字段。",
                    """
                    你从监管通报/公文中提取结构化字段，供人工确认后录入台账，不要自行落库。
                    文中有几条漏洞就提取几条，不要合并成一条，也不要编造文中没有的漏洞或 CVE。
                    必须输出一个 JSON 对象，顶层键为：
                    docNo, noticeName, issuedAt, agency, sourceType, applyYear, batchLabel, investigateScope, items。
                    items 是数组，每个元素是一条台账草稿，键为：
                    regNo, title, agency, sourceType, docNo, noticeName, issuedAt,
                    cveId, cnvdId, cnnvdId, vendorVulnId, severity, vulnType,
                    affectedComponent, affectedVersionRange, investigateDeadline, fixDeadline,
                    applyYear, batchLabel, investigateScope, remediationReq, referenceUrl。
                    顶层字段是整份公文的共用信息；条目缺机关/文号/日期/来源时沿用顶层。
                    agency 只能是 PBOC, NFRA, CAC, MIIT, MPS, SUPERIOR, OTHER。
                    sourceType 只能是 TWO_HIGH_ONE_WEAK, NOTICE, SPECIAL_CHECK, ONSITE, SELF_CHECK, OTHER。
                    条目自己的来源类型与公文不同时，用该条目自己的。
                    severity 只能是 CRITICAL, HIGH, MEDIUM, LOW 或空字符串。
                    日期用 yyyy-MM-dd。缺失填空字符串。同一 CVE/CNVD 只保留一条。最多 40 条。
                    """,
                    """
                    从下面监管通报/公文正文提取全部漏洞条目。只输出 JSON（含 items 数组）。缺失字段用空字符串，日期用 yyyy-MM-dd。不要编造编号。

                    {{text}}
                    """,
                    List.of(new Placeholder("text", "通报正文"))));

    private static final List<Placeholder> SAST_EXTRA = List.of(
            new Placeholder("sourceTypeName", "平台漏洞类型"),
            new Placeholder("sourceRepoUrl", "代码仓库"),
            new Placeholder("sourceRepoBranch", "代码分支"),
            new Placeholder("cvssVector", "CVSS向量"));

    private static final List<Placeholder> SCA_EXTRA = List.of(
            new Placeholder("sourceTypeName", "平台漏洞类型"),
            new Placeholder("componentName", "组件名称"),
            new Placeholder("fixedVersion", "修复版本"),
            new Placeholder("ghsaId", "GHSA"),
            new Placeholder("osvId", "OSV"),
            new Placeholder("cpe", "CPE"),
            new Placeholder("dependencyScope", "依赖层级"),
            new Placeholder("vulnIntelStatus", "情报状态"),
            new Placeholder("cvssVector", "CVSS向量"));

    private static final List<Placeholder> WEB_EXTRA = List.of(
            new Placeholder("sourceTypeName", "平台漏洞类型"),
            new Placeholder("protocol", "协议"),
            new Placeholder("requestMethod", "请求方法"),
            new Placeholder("port", "端口"),
            new Placeholder("references", "参考链接"),
            new Placeholder("cvssVector", "CVSS向量"));

    private static final Map<String, String> TYPE_FOCUS = Map.of(
            "SAST", "本条是静态代码扫描（SAST）。结合文件位置、规则编号和代码片段判断是否真实可达；不要把扫描器规则号当成 CVE。",
            "SCA", "本条是开源组件漏洞（SCA）。结合组件名、受影响版本和修复版本说明「用了哪个库、版本在不在范围内」。没有版本信息时明确写材料不足。",
            "PENTEST", "本条是渗透测试发现。结合入口、协议/方法和证据说明攻击路径，以及要不要账号或出网。",
            "DAST", "本条是 Web 扫描发现。结合 URL/接口位置、协议方法和是否可能从外网访问来写。",
            "IAST", "本条是交互式扫描（IAST）。结合运行时位置和请求信息说明是否真实触发。");

    private static final Map<String, String> TYPE_USER = Map.ofEntries(
            Map.entry("SAST", """
                    请解读下面这条 SAST 漏洞。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    材料不足时在对应字段写「现有材料未说明」，不要编造利用链或攻击步骤。

                    sourceType: {{sourceTypeName}}
                    title: {{title}}
                    severity: {{severity}}
                    vendorVulnId: {{vendorVulnId}}
                    cweId: {{cweId}}
                    location: {{location}}
                    repo: {{sourceRepoUrl}}
                    branch: {{sourceRepoBranch}}
                    description: {{description}}
                    evidence: {{evidence}}
                    remediation: {{remediation}}
                    """),
            Map.entry("SCA", """
                    请解读下面这条开源组件（SCA）漏洞。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    重点说明组件是否在用、版本是否落在受影响范围。材料不足时写「现有材料未说明」，不要编造。

                    sourceType: {{sourceTypeName}}
                    title: {{title}}
                    severity: {{severity}}
                    cveId: {{cveId}}
                    ghsaId: {{ghsaId}}
                    component: {{component}}
                    componentName: {{componentName}}
                    versionRange: {{versionRange}}
                    fixedVersion: {{fixedVersion}}
                    cpe: {{cpe}}
                    dependencyScope: {{dependencyScope}}
                    cvss: {{cvss}}
                    description: {{description}}
                    impact: {{impact}}
                    remediation: {{remediation}}
                    """),
            Map.entry("PENTEST", """
                    请解读下面这条渗透测试发现。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    材料不足时写「现有材料未说明」，不要编造未出现在证据里的步骤。

                    sourceType: {{sourceTypeName}}
                    title: {{title}}
                    severity: {{severity}}
                    cweId: {{cweId}}
                    location: {{location}}
                    protocol: {{protocol}}
                    requestMethod: {{requestMethod}}
                    port: {{port}}
                    description: {{description}}
                    evidence: {{evidence}}
                    impact: {{impact}}
                    remediation: {{remediation}}
                    """),
            Map.entry("DAST", """
                    请解读下面这条 Web 扫描发现。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    材料不足时写「现有材料未说明」，不要编造未出现在证据里的步骤。

                    sourceType: {{sourceTypeName}}
                    title: {{title}}
                    severity: {{severity}}
                    cweId: {{cweId}}
                    location: {{location}}
                    protocol: {{protocol}}
                    requestMethod: {{requestMethod}}
                    port: {{port}}
                    cvss: {{cvss}}
                    description: {{description}}
                    evidence: {{evidence}}
                    impact: {{impact}}
                    remediation: {{remediation}}
                    """),
            Map.entry("IAST", """
                    请解读下面这条 IAST 发现。面向安全技术能力不强的管理员写通俗说明，只输出一个合法 JSON 对象（键和值都用双引号，换行写成 \\n）。
                    材料不足时写「现有材料未说明」，不要编造。

                    sourceType: {{sourceTypeName}}
                    title: {{title}}
                    severity: {{severity}}
                    cweId: {{cweId}}
                    location: {{location}}
                    protocol: {{protocol}}
                    requestMethod: {{requestMethod}}
                    description: {{description}}
                    evidence: {{evidence}}
                    remediation: {{remediation}}
                    """));

    private AiPromptCatalog() {
    }

    public static List<Purpose> purposes() {
        return PURPOSES;
    }

    public static Purpose require(String code) {
        return PURPOSES.stream()
                .filter(p -> p.code().equals(code))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("未知提示词用途：" + code));
    }

    public static boolean supportsSourceTypes(String purposeCode) {
        return INTERPRET.equals(purposeCode);
    }

    public static List<Placeholder> placeholdersFor(String purposeCode, String sourceTypeCode,
                                                    List<Placeholder> extraCustom) {
        Purpose def = require(purposeCode);
        if (!INTERPRET.equals(purposeCode) || sourceTypeCode == null || sourceTypeCode.isBlank()) {
            return mergePlaceholders(def.placeholders(), extraCustom);
        }
        List<Placeholder> extras = extrasFor(sourceTypeCode);
        return mergePlaceholders(mergePlaceholders(def.placeholders(), extras), extraCustom);
    }

    public static String recommendedSystem(String purposeCode, String sourceTypeCode) {
        Purpose def = require(purposeCode);
        if (!INTERPRET.equals(purposeCode) || sourceTypeCode == null || sourceTypeCode.isBlank()) {
            return def.defaultSystem();
        }
        String focus = TYPE_FOCUS.get(sourceTypeCode.toUpperCase(Locale.ROOT));
        if (focus == null || focus.isBlank()) {
            return def.defaultSystem();
        }
        return def.defaultSystem().trim() + "\n\n" + focus;
    }

    public static String recommendedUser(String purposeCode, String sourceTypeCode) {
        Purpose def = require(purposeCode);
        if (!INTERPRET.equals(purposeCode) || sourceTypeCode == null || sourceTypeCode.isBlank()) {
            return def.defaultUser();
        }
        String typed = TYPE_USER.get(sourceTypeCode.toUpperCase(Locale.ROOT));
        return typed == null || typed.isBlank() ? def.defaultUser() : typed;
    }

    private static List<Placeholder> extrasFor(String sourceTypeCode) {
        String code = sourceTypeCode.toUpperCase(Locale.ROOT);
        return switch (code) {
            case "SAST" -> SAST_EXTRA;
            case "SCA" -> SCA_EXTRA;
            case "PENTEST", "DAST", "IAST" -> WEB_EXTRA;
            default -> mergePlaceholders(SAST_EXTRA, mergePlaceholders(SCA_EXTRA, WEB_EXTRA));
        };
    }

    private static List<Placeholder> mergePlaceholders(List<Placeholder> a, List<Placeholder> b) {
        LinkedHashMap<String, Placeholder> map = new LinkedHashMap<>();
        if (a != null) {
            for (Placeholder p : a) {
                map.put(p.key(), p);
            }
        }
        if (b != null) {
            for (Placeholder p : b) {
                map.putIfAbsent(p.key(), p);
            }
        }
        return new ArrayList<>(map.values());
    }

    public static String render(String template, Map<String, String> vars) {
        if (template == null || template.isBlank()) {
            return "";
        }
        Matcher m = PLACEHOLDER.matcher(template);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String key = m.group(1);
            String val = vars.getOrDefault(key, "");
            m.appendReplacement(sb, Matcher.quoteReplacement(val == null ? "" : val));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static Map<String, String> interpretVars(Vulnerability v) {
        return interpretVars(v, null);
    }

    public static Map<String, String> interpretVars(Vulnerability v, SourceType sourceType) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("title", nz(v.getTitle()));
        m.put("severity", nz(v.getSeverityLevel()));
        m.put("cveId", nz(v.getCveId()));
        m.put("vendorVulnId", nz(v.getVendorVulnId()));
        m.put("cweId", nz(v.getCweId()));
        m.put("vulnType", nz(v.getVulnType()));
        m.put("location", nz(v.getLocation()));
        m.put("component", nz(v.getAffectedComponent()));
        m.put("componentName", nz(v.getComponentName()));
        m.put("versionRange", nz(v.getAffectedVersionRange()));
        m.put("fixedVersion", nz(v.getFixedVersion()));
        m.put("ghsaId", nz(v.getGhsaId()));
        m.put("osvId", nz(v.getOsvId()));
        m.put("cpe", nz(v.getCpe()));
        m.put("dependencyScope", nz(v.getDependencyScope()));
        m.put("vulnIntelStatus", nz(v.getVulnIntelStatus()));
        m.put("cvss", v.getCvssScore() == null ? "" : String.valueOf(v.getCvssScore()));
        m.put("cvssVector", nz(v.getCvssVector()));
        m.put("protocol", nz(v.getProtocol()));
        m.put("requestMethod", nz(v.getRequestMethod()));
        m.put("port", v.getPort() == null ? "" : String.valueOf(v.getPort()));
        m.put("references", clip(v.getReferencesText(), 800));
        m.put("sourceRepoUrl", nz(v.getSourceRepoUrl()));
        m.put("sourceRepoBranch", nz(v.getSourceRepoBranch()));
        m.put("sourceTypeCode", sourceType == null ? nz(v.getSourceTypeCode()) : nz(sourceType.getCode()));
        m.put("sourceTypeName", sourceType == null ? nz(v.getSourceTypeCode()) : nz(sourceType.getName()));
        m.put("description", clip(v.getDescription(), 2500));
        m.put("impact", clip(v.getImpact(), 1500));
        m.put("remediation", clip(v.getRemediation(), 1500));
        m.put("evidence", clip(v.getEvidence(), 1200));
        if (v.getCustomFields() != null) {
            for (Map.Entry<String, Object> e : v.getCustomFields().entrySet()) {
                if (e.getKey() == null || !e.getKey().matches("[A-Za-z][A-Za-z0-9_]*")) {
                    continue;
                }
                if (m.containsKey(e.getKey())) {
                    continue;
                }
                m.put(e.getKey(), clip(e.getValue() == null ? "" : String.valueOf(e.getValue()), 800));
            }
        }
        return m;
    }

    public static Map<String, String> extractVars(String text) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("text", clip(text, 18000));
        return m;
    }

    private static String nz(String s) {
        return s == null ? "" : s.trim();
    }

    private static String clip(String s, int max) {
        if (s == null) {
            return "";
        }
        String t = s.trim();
        return t.length() <= max ? t : t.substring(0, max) + "…";
    }
}
