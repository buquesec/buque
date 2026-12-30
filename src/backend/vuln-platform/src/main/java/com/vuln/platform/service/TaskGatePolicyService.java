package com.vuln.platform.service;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.TaskGatePolicy;
import com.vuln.platform.domain.TaskGateTriggerLog;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.TaskGatePolicyRepository;
import com.vuln.platform.repository.TaskGateTriggerLogRepository;
import com.vuln.platform.util.SeverityLevels;
import com.vuln.platform.util.VulnSourceIdentity;
import lombok.RequiredArgsConstructor;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class TaskGatePolicyService {

    private final TaskGatePolicyRepository taskGatePolicyRepository;
    private final TaskGateTriggerLogRepository taskGateTriggerLogRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;

    @Transactional(readOnly = true)
    public List<Map<String, Object>> list() {
        Map<Long, Long> counts = triggerCounts();
        return taskGatePolicyRepository.findAllByOrderByIdDesc().stream()
                .map(p -> toView(p, counts.getOrDefault(p.getId(), 0L)))
                .toList();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(Long id) {
        return toView(require(id), taskGateTriggerLogRepository.countByPolicyId(id));
    }

    @Transactional(readOnly = true)
    public Page<Map<String, Object>> listTriggers(Long policyId, String keyword, String from, String to, int page, int size) {
        require(policyId);
        int safeSize = Math.min(Math.max(size, 1), 100);
        int safePage = Math.max(page, 0);
        String kw = str(keyword);
        OffsetDateTime fromAt = blankToNull(from) == null ? null : parseTime(from);
        OffsetDateTime toAt = blankToNull(to) == null ? null : parseTime(to);
        Specification<TaskGateTriggerLog> spec = (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            preds.add(cb.equal(root.get("policyId"), policyId));
            if (kw != null) {
                String pattern = "%" + kw.toLowerCase(Locale.ROOT) + "%";
                List<Predicate> or = new ArrayList<>();
                or.add(cb.like(cb.lower(cb.coalesce(root.get("taskName"), "")), pattern));
                or.add(cb.like(cb.lower(cb.coalesce(root.get("reason"), "")), pattern));
                Long idKw = longVal(kw);
                if (idKw != null) {
                    or.add(cb.equal(root.get("scanTaskId"), idKw));
                    or.add(cb.equal(root.get("syncJobId"), idKw));
                }
                preds.add(cb.or(or.toArray(Predicate[]::new)));
            }
            if (fromAt != null) {
                preds.add(cb.greaterThanOrEqualTo(root.get("triggeredAt"), fromAt));
            }
            if (toAt != null) {
                preds.add(cb.lessThanOrEqualTo(root.get("triggeredAt"), toAt));
            }
            return cb.and(preds.toArray(Predicate[]::new));
        };
        return taskGateTriggerLogRepository
                .findAll(spec, PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "triggeredAt")))
                .map(this::toTriggerView);
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, Long userId) {
        TaskGatePolicy p = new TaskGatePolicy();
        OffsetDateTime now = OffsetDateTime.now();
        p.setCreatedAt(now);
        p.setCreatedBy(userId);
        apply(p, body);
        p.setUpdatedAt(now);
        return toView(taskGatePolicyRepository.save(p), 0L);
    }

    @Transactional
    public Map<String, Object> update(Long id, Map<String, Object> body) {
        TaskGatePolicy p = require(id);
        apply(p, body);
        p.setUpdatedAt(OffsetDateTime.now());
        TaskGatePolicy saved = taskGatePolicyRepository.save(p);
        return toView(saved, taskGateTriggerLogRepository.countByPolicyId(saved.getId()));
    }

    @Transactional
    public void delete(Long id) {
        taskGatePolicyRepository.delete(require(id));
    }

    private TaskGatePolicy require(Long id) {
        return taskGatePolicyRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "门禁策略不存在"));
    }

    private void apply(TaskGatePolicy p, Map<String, Object> body) {
        String name = str(body.get("name"));
        if (name == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写策略名称");
        }
        p.setName(name);
        p.setEnabled(body.get("enabled") == null || bool(body.get("enabled")));
        ScopeType st = parseScopeType(str(body.get("scopeType")));
        Long scopeId = longVal(body.get("scopeId"));
        if (st != null && scopeId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择生效范围");
        }
        p.setScopeType(st);
        p.setScopeId(st == null ? null : scopeId);
        p.setRepoUrl(VulnSourceIdentity.blankToNull(str(body.get("repoUrl"))));
        p.setRepoBranch(VulnSourceIdentity.blankToNull(str(body.get("repoBranch"))));
        p.setEffectiveFrom(parseTime(body.get("effectiveFrom")));
        p.setEffectiveTo(parseTime(body.get("effectiveTo")));
        if (p.getEffectiveFrom() != null && p.getEffectiveTo() != null
                && p.getEffectiveTo().isBefore(p.getEffectiveFrom())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "结束时间不能早于开始时间");
        }
        p.setCountScope(TaskGateService.normalizeCountScope(str(body.get("countScope"))));
        p.setHonorBaseline(body.get("honorBaseline") == null || bool(body.get("honorBaseline")));
        p.setHonorWhitelist(body.get("honorWhitelist") == null || bool(body.get("honorWhitelist")));
        p.setFailCombine(TaskGateService.normalizeFailCombine(str(body.get("failCombine"))));
        List<Map<String, Object>> rules = parseFailRules(body.get("failRules"));
        if (rules.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少配置一条失败条件");
        }
        p.setFailRules(rules);
    }

    static List<Map<String, Object>> parseFailRules(Object raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!(raw instanceof List<?> list)) {
            return out;
        }
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> src = (Map<String, Object>) m;
            String type = TaskGateService.normalizeRuleType(src);
            int gt = 0;
            Object gtRaw = src.get("gt");
            if (gtRaw instanceof Number n) {
                gt = Math.max(0, n.intValue());
            } else if (gtRaw != null) {
                try {
                    gt = Math.max(0, Integer.parseInt(String.valueOf(gtRaw).trim()));
                } catch (NumberFormatException ignored) {
                    gt = 0;
                }
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("type", type);
            row.put("gt", gt);
            if ("SEVERITY_COUNT".equals(type)) {
                List<String> sevs = new ArrayList<>();
                if (src.get("severities") instanceof List<?> sl) {
                    for (Object o : sl) {
                        String n = SeverityLevels.normalize(String.valueOf(o));
                        if (n != null && List.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(n) && !sevs.contains(n)) {
                            sevs.add(n);
                        }
                    }
                }
                if (sevs.isEmpty()) {
                    continue;
                }
                row.put("severities", sevs);
            } else if ("REGULATORY_COUNT".equals(type)) {
                // count of regulatory hits; no keyword
            } else {
                String value = str(src.get("value"));
                if (value == null) {
                    continue;
                }
                row.put("value", value);
            }
            out.add(row);
        }
        return out;
    }

    public Map<String, Object> toView(TaskGatePolicy p) {
        return toView(p, taskGateTriggerLogRepository.countByPolicyId(p.getId()));
    }

    private Map<String, Object> toView(TaskGatePolicy p, long triggerCount) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId());
        m.put("name", p.getName());
        m.put("enabled", p.isEnabled());
        m.put("scopeType", p.getScopeType() == null ? null : p.getScopeType().name());
        m.put("scopeId", p.getScopeId());
        m.put("scopeName", resolveScopeName(p.getScopeType(), p.getScopeId()));
        m.put("repoUrl", p.getRepoUrl());
        m.put("repoBranch", p.getRepoBranch());
        m.put("effectiveFrom", p.getEffectiveFrom());
        m.put("effectiveTo", p.getEffectiveTo());
        m.put("countScope", p.getCountScope());
        m.put("honorBaseline", p.isHonorBaseline());
        m.put("honorWhitelist", p.isHonorWhitelist());
        m.put("failCombine", p.getFailCombine() == null ? "OR" : p.getFailCombine());
        m.put("failRules", p.getFailRules() == null ? List.of() : p.getFailRules());
        m.put("triggerCount", triggerCount);
        m.put("createdBy", p.getCreatedBy());
        m.put("createdAt", p.getCreatedAt());
        m.put("updatedAt", p.getUpdatedAt());
        return m;
    }

    private Map<String, Object> toTriggerView(TaskGateTriggerLog l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId());
        m.put("policyId", l.getPolicyId());
        m.put("scanTaskId", l.getScanTaskId());
        m.put("syncJobId", l.getSyncJobId());
        m.put("taskName", l.getTaskName());
        m.put("triggeredAt", l.getTriggeredAt());
        m.put("result", l.getResult());
        m.put("reason", l.getReason());
        m.put("hitCount", l.getHitCount());
        m.put("countScope", l.getCountScope());
        return m;
    }

    private Map<Long, Long> triggerCounts() {
        Map<Long, Long> out = new HashMap<>();
        for (Object[] row : taskGateTriggerLogRepository.countGroupedByPolicyId()) {
            if (row[0] instanceof Number id && row[1] instanceof Number n) {
                out.put(id.longValue(), n.longValue());
            }
        }
        return out;
    }

    private String resolveScopeName(ScopeType scopeType, Long scopeId) {
        if (scopeType == null || scopeId == null) {
            return "全平台";
        }
        return switch (scopeType) {
            case PROJECT -> projectAssetRepository.findById(scopeId).map(a -> a.getName()).orElse("#" + scopeId);
            case APP_SYSTEM -> appSystemRepository.findById(scopeId).map(a -> a.getName()).orElse("#" + scopeId);
            case APP_SUBSYSTEM -> appSubsystemRepository.findById(scopeId).map(a -> a.getName()).orElse("#" + scopeId);
        };
    }

    private static ScopeType parseScopeType(String raw) {
        if (raw == null || raw.isBlank()
                || "ALL".equalsIgnoreCase(raw) || "PLATFORM".equalsIgnoreCase(raw)) {
            return null;
        }
        try {
            return ScopeType.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无效的范围类型");
        }
    }

    private static String blankToNull(String raw) {
        return str(raw);
    }

    private static OffsetDateTime parseTime(Object raw) {
        if (raw == null) {
            return null;
        }
        String s = String.valueOf(raw).trim();
        if (s.isEmpty() || "null".equalsIgnoreCase(s)) {
            return null;
        }
        try {
            return OffsetDateTime.parse(s);
        } catch (Exception e) {
            try {
                return java.time.LocalDateTime.parse(s.replace(' ', 'T')).atOffset(java.time.ZoneOffset.ofHours(8));
            } catch (Exception e2) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "时间格式无效");
            }
        }
    }

    private static String str(Object v) {
        if (v == null) {
            return null;
        }
        String s = String.valueOf(v).trim();
        return s.isEmpty() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static Long longVal(Object v) {
        if (v == null || v instanceof String s && s.isBlank()) {
            return null;
        }
        if (v instanceof Number n) {
            return n.longValue();
        }
        try {
            return Long.parseLong(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean bool(Object v) {
        if (v instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(v));
    }
}
