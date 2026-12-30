package com.vuln.platform.service;

import com.vuln.platform.domain.VulnAutoCloseRule;
import com.vuln.platform.repository.VulnAutoCloseRuleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class VulnAutoCloseRuleService {

    public static final long PRIMARY_RULE_ID = 1L;

    public static final Set<String> SUPPORTED_FIELDS = Set.of(
            "tool_instance_id", "external_id", "vendor_vuln_id", "cve_id", "title", "fingerprint", "repo_branch");

    private final VulnAutoCloseRuleRepository vulnAutoCloseRuleRepository;

    @Transactional(readOnly = true)
    public Map<String, Object> getRule() {
        return toView(requireOrDefault());
    }

    @Transactional
    public Map<String, Object> updateRule(boolean enabled, List<String> matchFields) {
        List<String> normalized = normalizeFields(matchFields);
        if (normalized.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个匹配字段");
        }
        VulnAutoCloseRule rule = vulnAutoCloseRuleRepository.findById(PRIMARY_RULE_ID).orElse(null);
        OffsetDateTime now = OffsetDateTime.now();
        if (rule == null) {
            rule = new VulnAutoCloseRule();
            rule.setId(PRIMARY_RULE_ID);
            rule.setCreatedAt(now);
        }
        rule.setEnabled(enabled);
        rule.setMatchFields(normalized);
        rule.setUpdatedAt(now);
        return toView(vulnAutoCloseRuleRepository.save(rule));
    }

    @Transactional(readOnly = true)
    public VulnAutoCloseRule requireEnabledOrNull() {
        VulnAutoCloseRule rule = requireOrDefault();
        return rule.isEnabled() ? rule : null;
    }

    private VulnAutoCloseRule requireOrDefault() {
        return vulnAutoCloseRuleRepository.findById(PRIMARY_RULE_ID).orElseGet(this::defaultRule);
    }

    private VulnAutoCloseRule defaultRule() {
        VulnAutoCloseRule rule = new VulnAutoCloseRule();
        rule.setId(PRIMARY_RULE_ID);
        rule.setEnabled(false);
        rule.setMatchFields(List.of("external_id"));
        OffsetDateTime now = OffsetDateTime.now();
        rule.setCreatedAt(now);
        rule.setUpdatedAt(now);
        return rule;
    }

    public static List<String> normalizeFields(List<String> raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) {
            return out;
        }
        for (String f : raw) {
            String n = normalizeField(f);
            if (n != null && !out.contains(n)) {
                out.add(n);
            }
        }
        return out;
    }

    public static String normalizeField(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String f = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        return switch (f) {
            case "external_id", "externalid", "ext_id" -> "external_id";
            case "vendor_vuln_id", "vendorvulnid", "vendor_id" -> "vendor_vuln_id";
            case "cve_id", "cveid", "cve" -> "cve_id";
            case "title" -> "title";
            case "fingerprint", "fp" -> "fingerprint";
            case "repo_branch", "repobranch", "branch", "source_repo_branch", "repo" -> "repo_branch";
            case "tool_instance_id", "toolinstanceid", "tool_instance", "toolinstance", "instance" -> "tool_instance_id";
            default -> SUPPORTED_FIELDS.contains(f) ? f : null;
        };
    }

    public static String fieldLabel(String fieldKey) {
        String n = normalizeField(fieldKey);
        return switch (n == null ? fieldKey : n) {
            case "external_id" -> "外部ID";
            case "vendor_vuln_id" -> "第三方漏洞编号";
            case "cve_id" -> "CVE";
            case "title" -> "标题";
            case "fingerprint" -> "指纹";
            case "repo_branch" -> "代码分支";
            case "tool_instance_id" -> "同一工具实例";
            default -> fieldKey;
        };
    }

    private Map<String, Object> toView(VulnAutoCloseRule rule) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", rule.getId());
        m.put("enabled", rule.isEnabled());
        m.put("matchFields", rule.getMatchFields() == null ? List.of() : rule.getMatchFields());
        List<Map<String, String>> fieldOptions = new ArrayList<>();
        for (String code : List.of("tool_instance_id", "external_id", "vendor_vuln_id", "cve_id", "title", "fingerprint", "repo_branch")) {
            Map<String, String> opt = new LinkedHashMap<>();
            opt.put("code", code);
            opt.put("label", fieldLabel(code));
            fieldOptions.add(opt);
        }
        m.put("fieldOptions", fieldOptions);
        m.put("updatedAt", rule.getUpdatedAt());
        return m;
    }
}
