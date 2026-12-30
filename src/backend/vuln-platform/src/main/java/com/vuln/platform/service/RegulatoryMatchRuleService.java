package com.vuln.platform.service;

import com.vuln.platform.domain.RegulatoryMatchRule;
import com.vuln.platform.repository.RegulatoryMatchRuleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class RegulatoryMatchRuleService {

    public static final long PRIMARY_RULE_ID = 1L;
    public static final List<String> DEFAULT_FIELDS = List.of(
            "cve_id", "vendor_vuln_id", "cnvd_id", "cnnvd_id");
    public static final List<String> ALL_FIELDS = List.of(
            "cve_id", "vendor_vuln_id", "cnvd_id", "cnnvd_id",
            "affected_component", "affected_version_range");
    public static final Set<String> SUPPORTED_FIELDS = Set.copyOf(ALL_FIELDS);

    private final RegulatoryMatchRuleRepository repository;

    @Transactional(readOnly = true)
    public Map<String, Object> getRule() {
        return toView(requireOrDefault());
    }

    @Transactional
    public Map<String, Object> updateRule(boolean enabled, List<String> matchFields) {
        List<String> normalized = normalizeFields(matchFields);
        if (normalized.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少启用一个匹配字段");
        }
        RegulatoryMatchRule rule = repository.findById(PRIMARY_RULE_ID).orElse(null);
        OffsetDateTime now = OffsetDateTime.now();
        if (rule == null) {
            rule = new RegulatoryMatchRule();
            rule.setId(PRIMARY_RULE_ID);
            rule.setCreatedAt(now);
        }
        rule.setEnabled(enabled);
        rule.setMatchFields(normalized);
        rule.setUpdatedAt(now);
        return toView(repository.save(rule));
    }

    /** 关闭自动关联或尚未配置时返回空列表。顺序即优先级。 */
    @Transactional(readOnly = true)
    public List<String> enabledFieldsOrEmpty() {
        RegulatoryMatchRule rule = requireOrDefault();
        if (!rule.isEnabled()) {
            return List.of();
        }
        List<String> fields = normalizeFields(rule.getMatchFields());
        return fields.isEmpty() ? DEFAULT_FIELDS : fields;
    }

    public static List<String> normalizeFields(List<String> raw) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (raw == null) {
            return new ArrayList<>();
        }
        for (String f : raw) {
            String n = normalizeField(f);
            if (n != null) {
                out.add(n);
            }
        }
        return new ArrayList<>(out);
    }

    public static String normalizeField(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String f = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        return switch (f) {
            case "cve_id", "cveid", "cve" -> "cve_id";
            case "vendor_vuln_id", "vendorvulnid", "vendor_id", "vendor" -> "vendor_vuln_id";
            case "cnvd_id", "cnvdid", "cnvd" -> "cnvd_id";
            case "cnnvd_id", "cnnvdid", "cnnvd" -> "cnnvd_id";
            case "affected_component", "component", "component_name" -> "affected_component";
            case "affected_version_range", "version_range", "version" -> "affected_version_range";
            default -> SUPPORTED_FIELDS.contains(f) ? f : null;
        };
    }

    public static String fieldLabel(String fieldKey) {
        String n = normalizeField(fieldKey);
        return switch (n == null ? fieldKey : n) {
            case "cve_id" -> "CVE";
            case "vendor_vuln_id" -> "厂商编号";
            case "cnvd_id" -> "CNVD";
            case "cnnvd_id" -> "CNNVD";
            case "affected_component" -> "影响组件";
            case "affected_version_range" -> "版本范围";
            default -> fieldKey;
        };
    }

    public static String matchTypeOf(String fieldKey) {
        String n = normalizeField(fieldKey);
        return switch (n == null ? "" : n) {
            case "cve_id" -> "CVE";
            case "vendor_vuln_id" -> "VENDOR";
            case "cnvd_id" -> "CNVD";
            case "cnnvd_id" -> "CNNVD";
            case "affected_component" -> "COMPONENT";
            case "affected_version_range" -> "VERSION";
            default -> null;
        };
    }

    private RegulatoryMatchRule requireOrDefault() {
        return repository.findById(PRIMARY_RULE_ID).orElseGet(this::defaultRule);
    }

    private RegulatoryMatchRule defaultRule() {
        RegulatoryMatchRule rule = new RegulatoryMatchRule();
        rule.setId(PRIMARY_RULE_ID);
        rule.setEnabled(true);
        rule.setMatchFields(new ArrayList<>(DEFAULT_FIELDS));
        OffsetDateTime now = OffsetDateTime.now();
        rule.setCreatedAt(now);
        rule.setUpdatedAt(now);
        return rule;
    }

    private Map<String, Object> toView(RegulatoryMatchRule rule) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", rule.getId());
        m.put("enabled", rule.isEnabled());
        m.put("matchFields", rule.getMatchFields() == null ? List.of() : rule.getMatchFields());
        List<Map<String, String>> fieldOptions = new ArrayList<>();
        for (String code : ALL_FIELDS) {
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
