package com.vuln.platform.service;

import com.vuln.platform.domain.IngestSkipRule;
import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.repository.IngestSkipRuleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class IngestSkipRuleService {

    /** 种子：同系统模块第三方编号去重 */
    public static final long PRIMARY_SUBSYSTEM_RULE_ID = 1L;

    private final IngestSkipRuleRepository ingestSkipRuleRepository;

    @Transactional(readOnly = true)
    public List<Map<String, Object>> list() {
        return ingestSkipRuleRepository.findAll().stream()
                .sorted((a, b) -> Integer.compare(a.getPriority(), b.getPriority()))
                .map(this::toView)
                .toList();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> primarySubsystemRule() {
        IngestSkipRule rule = ingestSkipRuleRepository.findById(PRIMARY_SUBSYSTEM_RULE_ID)
                .orElseGet(this::defaultPrimary);
        return toView(rule);
    }

    /**
     * 更新「同系统模块」主防重复规则：启用开关 + 匹配字段。
     */
    @Transactional
    public Map<String, Object> updatePrimarySubsystemRule(boolean enabled, List<String> matchFields) {
        List<String> normalized = normalizeFields(matchFields);
        if (normalized.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个匹配字段");
        }
        IngestSkipRule rule = ingestSkipRuleRepository.findById(PRIMARY_SUBSYSTEM_RULE_ID).orElse(null);
        OffsetDateTime now = OffsetDateTime.now();
        if (rule == null) {
            rule = new IngestSkipRule();
            rule.setName("同系统模块业务键去重");
            rule.setPriority(10);
            rule.setMatchMode("ALL");
            rule.setScopeType(ScopeType.APP_SUBSYSTEM);
            rule.setEmptyFieldPolicy("SKIP_RULE");
            rule.setOnMatch("SKIP_INSERT");
            rule.setCreatedAt(now);
        }
        rule.setEnabled(enabled);
        rule.setMatchFields(normalized);
        rule.setScopeType(ScopeType.APP_SUBSYSTEM);
        rule.setMatchMode("ALL");
        rule.setEmptyFieldPolicy("SKIP_RULE");
        rule.setOnMatch("SKIP_INSERT");
        rule.setUpdatedAt(now);
        if (rule.getName() == null || rule.getName().isBlank()) {
            rule.setName("同系统模块业务键去重");
        }
        return toView(ingestSkipRuleRepository.save(rule));
    }

    private IngestSkipRule defaultPrimary() {
        // 是否同一条仅由防重复规则判定（同系统模块 + 同版本 + 所选字段均相同）
        IngestSkipRule rule = new IngestSkipRule();
        rule.setId(PRIMARY_SUBSYSTEM_RULE_ID);
        rule.setName("同系统模块第三方编号去重（已停用：改用外部ID唯一）");
        rule.setEnabled(false);
        rule.setPriority(10);
        rule.setMatchFields(List.of("tool_instance_id", "vendor_vuln_id"));
        rule.setMatchMode("ALL");
        rule.setScopeType(ScopeType.APP_SUBSYSTEM);
        rule.setEmptyFieldPolicy("SKIP_RULE");
        rule.setOnMatch("SKIP_INSERT");
        return rule;
    }

    private List<String> normalizeFields(List<String> raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) {
            return out;
        }
        for (String f : raw) {
            String n = VulnDuplicateGuard.normalizeField(f);
            if (n != null && !out.contains(n)) {
                out.add(n);
            }
        }
        return out;
    }

    private Map<String, Object> toView(IngestSkipRule rule) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", rule.getId());
        m.put("name", rule.getName());
        m.put("enabled", rule.isEnabled());
        m.put("priority", rule.getPriority());
        m.put("matchFields", rule.getMatchFields() == null ? List.of() : rule.getMatchFields());
        m.put("matchMode", rule.getMatchMode());
        m.put("scopeType", rule.getScopeType() == null ? null : rule.getScopeType().name());
        m.put("emptyFieldPolicy", rule.getEmptyFieldPolicy());
        m.put("onMatch", rule.getOnMatch());
        List<Map<String, String>> fieldOptions = new ArrayList<>();
        for (String code : VulnDuplicateGuard.FIELD_CODES) {
            Map<String, String> opt = new LinkedHashMap<>();
            opt.put("code", code);
            opt.put("label", VulnDuplicateGuard.fieldLabel(code));
            fieldOptions.add(opt);
        }
        m.put("fieldOptions", fieldOptions);
        m.put("updatedAt", rule.getUpdatedAt());
        return m;
    }
}
