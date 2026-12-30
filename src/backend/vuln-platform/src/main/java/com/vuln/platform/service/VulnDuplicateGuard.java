package com.vuln.platform.service;

import com.vuln.platform.domain.IngestSkipRule;
import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.IngestSkipRuleRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import jakarta.persistence.criteria.Predicate;
import lombok.RequiredArgsConstructor;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 同系统模块且同版本下，规则里的字段都相同才视为重复。
 * 空字段按空对空比较，不再因为分支为空就整条规则跳过并再插一条。
 * 录入 / 导入 / 同步共用；禁止跨系统合并。
 */
@Service
@RequiredArgsConstructor
public class VulnDuplicateGuard {

    public static final List<String> FIELD_CODES = List.of(
            "tool_instance_id", "external_id", "vendor_vuln_id", "cve_id", "title", "fingerprint", "repo_branch");

    public static final Set<String> SUPPORTED_FIELDS = Set.copyOf(FIELD_CODES);

    private final IngestSkipRuleRepository ingestSkipRuleRepository;
    private final VulnerabilityRepository vulnerabilityRepository;

    public record FieldSnapshot(
            String externalId,
            String vendorVulnId,
            String cveId,
            String title,
            String fingerprint,
            String sourceRepoUrl,
            String sourceRepoBranch,
            String appSubsystemVersion,
            String toolInstanceId
    ) {
        public static FieldSnapshot of(Vulnerability v) {
            if (v == null) {
                return new FieldSnapshot(null, null, null, null, null, null, null, null, null);
            }
            return new FieldSnapshot(v.getExternalId(), v.getVendorVulnId(), v.getCveId(), v.getTitle(),
                    v.getFingerprint(), v.getSourceRepoUrl(), v.getSourceRepoBranch(), v.getAppSubsystemVersion(),
                    v.getToolInstanceId());
        }

        public static FieldSnapshot of(String vendorVulnId, String cveId, String title, String fingerprint) {
            return new FieldSnapshot(null, vendorVulnId, cveId, title, fingerprint, null, null, null, null);
        }

        public static FieldSnapshot of(String externalId, String vendorVulnId, String cveId, String title,
                                       String fingerprint, String sourceRepoUrl, String sourceRepoBranch) {
            return of(externalId, vendorVulnId, cveId, title, fingerprint, sourceRepoUrl, sourceRepoBranch, null, null);
        }

        public static FieldSnapshot of(String externalId, String vendorVulnId, String cveId, String title,
                                       String fingerprint, String sourceRepoUrl, String sourceRepoBranch,
                                       String appSubsystemVersion) {
            return of(externalId, vendorVulnId, cveId, title, fingerprint, sourceRepoUrl, sourceRepoBranch,
                    appSubsystemVersion, null);
        }

        public static FieldSnapshot of(String externalId, String vendorVulnId, String cveId, String title,
                                       String fingerprint, String sourceRepoUrl, String sourceRepoBranch,
                                       String appSubsystemVersion, String toolInstanceId) {
            return new FieldSnapshot(externalId, vendorVulnId, cveId, title, fingerprint,
                    sourceRepoUrl, sourceRepoBranch, appSubsystemVersion, toolInstanceId);
        }
    }

    public record Hit(IngestSkipRule rule, Vulnerability existing) {
    }

    /** 查找首条命中规则；无命中返回 empty。 */
    public Optional<Hit> findHit(ScopeType preferredScopeHint,
                                 Long appSubsystemId,
                                 Long appSystemId,
                                 Long projectAssetId,
                                 FieldSnapshot fields,
                                 Long excludeVulnId) {
        List<IngestSkipRule> rules = ingestSkipRuleRepository.findByEnabledTrueOrderByPriorityAsc();
        for (IngestSkipRule rule : rules) {
            Optional<Vulnerability> matched = matchRule(rule, appSubsystemId, appSystemId, projectAssetId, fields, excludeVulnId);
            if (matched.isPresent()) {
                return Optional.of(new Hit(rule, matched.get()));
            }
        }
        return Optional.empty();
    }

    public void requireNoDuplicate(Long appSubsystemId,
                                   Long appSystemId,
                                   Long projectAssetId,
                                   FieldSnapshot fields,
                                   Long excludeVulnId) {
        findHit(ScopeType.APP_SUBSYSTEM, appSubsystemId, appSystemId, projectAssetId, fields, excludeVulnId)
                .ifPresent(hit -> {
                    throw new ResponseStatusException(HttpStatus.CONFLICT,
                            buildConflictMessage(hit.rule(), hit.existing()));
                });
    }

    /** 已关闭（含误报/风险接受关闭）的漏洞可再次导入时重开，不按冲突拒绝。 */
    public static boolean isClosedLike(Vulnerability vuln) {
        if (vuln == null || vuln.getDispositionStatus() == null) {
            return false;
        }
        String s = vuln.getDispositionStatus().trim().toUpperCase(Locale.ROOT);
        return "CLOSED".equals(s) || "FALSE_POSITIVE".equals(s) || "ACCEPTED".equals(s);
    }

    public Optional<Vulnerability> matchRule(IngestSkipRule rule,
                                             Long appSubsystemId,
                                             Long appSystemId,
                                             Long projectAssetId,
                                             FieldSnapshot fields,
                                             Long excludeVulnId) {
        if (rule == null || !rule.isEnabled()) {
            return Optional.empty();
        }
        List<String> matchFields = rule.getMatchFields();
        if (matchFields == null || matchFields.isEmpty()) {
            return Optional.empty();
        }

        Map<String, String> values = resolveValues(matchFields, fields);
        List<String> blankFields = new ArrayList<>();
        for (String f : matchFields) {
            String key = normalizeField(f);
            if (key == null || values.containsKey(key)) {
                continue;
            }
            blankFields.add(key);
        }
        if (values.isEmpty()) {
            // 参与匹配的字段全部为空时不去碰别的空记录
            return Optional.empty();
        }

        Long scopeId = resolveScopeId(rule.getScopeType(), appSubsystemId, appSystemId, projectAssetId);
        if (scopeId == null && appSubsystemId == null) {
            return Optional.empty();
        }

        Specification<Vulnerability> spec = buildSpec(
                rule.getScopeType(), scopeId, appSubsystemId, values, blankFields, excludeVulnId, fields);
        return vulnerabilityRepository.findAll(spec).stream().findFirst();
    }

    /** 同一模块、同一版本下，CVE 或外部编号单独相同也算重复。 */
    public Optional<Vulnerability> findSameBusinessKey(Long appSubsystemId,
                                                       String appSubsystemVersion,
                                                       String externalId,
                                                       String cveId,
                                                       Long excludeVulnId) {
        String external = blankToNull(externalId);
        String cve = blankToNull(cveId);
        if (appSubsystemId == null || (external == null && cve == null)) {
            return Optional.empty();
        }
        String version = blankToNull(appSubsystemVersion);
        Specification<Vulnerability> spec = (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            preds.add(cb.isNull(root.get("deletedAt")));
            preds.add(cb.equal(root.get("appSubsystemId"), appSubsystemId));
            if (version == null) {
                preds.add(cb.or(
                        cb.isNull(root.get("appSubsystemVersion")),
                        cb.equal(cb.trim(root.get("appSubsystemVersion")), "")));
            } else {
                preds.add(cb.equal(cb.lower(cb.trim(root.get("appSubsystemVersion"))),
                        version.toLowerCase(Locale.ROOT)));
            }
            if (excludeVulnId != null) {
                preds.add(cb.notEqual(root.get("id"), excludeVulnId));
            }
            List<Predicate> keys = new ArrayList<>();
            if (external != null) {
                keys.add(cb.equal(cb.lower(root.get("externalId")), external.toLowerCase(Locale.ROOT)));
            }
            if (cve != null) {
                keys.add(cb.equal(cb.lower(root.get("cveId")), cve.toLowerCase(Locale.ROOT)));
            }
            preds.add(cb.or(keys.toArray(Predicate[]::new)));
            return cb.and(preds.toArray(Predicate[]::new));
        };
        return vulnerabilityRepository.findAll(spec).stream().findFirst();
    }

    private Specification<Vulnerability> buildSpec(ScopeType scopeType,
                                                   Long scopeId,
                                                   Long appSubsystemId,
                                                   Map<String, String> values,
                                                   List<String> blankFields,
                                                   Long excludeVulnId,
                                                   FieldSnapshot fields) {
        return (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            preds.add(cb.isNull(root.get("deletedAt")));
            // 前置：有系统模块时必须同模块，禁止跨系统/跨模块合并
            if (appSubsystemId != null) {
                preds.add(cb.equal(root.get("appSubsystemId"), appSubsystemId));
            } else if (scopeType != null && scopeId != null) {
                switch (scopeType) {
                    case APP_SUBSYSTEM -> preds.add(cb.equal(root.get("appSubsystemId"), scopeId));
                    case APP_SYSTEM -> preds.add(cb.equal(root.get("appSystemId"), scopeId));
                    case PROJECT -> preds.add(cb.equal(root.get("projectAssetId"), scopeId));
                }
            }
            // 前置：同版本（空版本只匹配空版本）
            String version = fields == null ? null : blankToNull(fields.appSubsystemVersion());
            if (version == null) {
                preds.add(cb.or(
                        cb.isNull(root.get("appSubsystemVersion")),
                        cb.equal(cb.trim(root.get("appSubsystemVersion")), "")));
            } else {
                preds.add(cb.equal(cb.lower(cb.trim(root.get("appSubsystemVersion"))),
                        version.toLowerCase(Locale.ROOT)));
            }
            if (excludeVulnId != null) {
                preds.add(cb.notEqual(root.get("id"), excludeVulnId));
            }

            List<Predicate> fieldPreds = new ArrayList<>();
            for (Map.Entry<String, String> e : values.entrySet()) {
                String attr = entityAttr(e.getKey());
                if (attr == null) {
                    continue;
                }
                fieldPreds.add(cb.equal(cb.lower(root.get(attr)), e.getValue().toLowerCase(Locale.ROOT)));
            }
            if (values.containsKey("repo_branch") && fields != null) {
                String url = blankToNull(fields.sourceRepoUrl());
                if (url != null) {
                    fieldPreds.add(cb.equal(cb.lower(cb.trim(root.get("sourceRepoUrl"))),
                            url.toLowerCase(Locale.ROOT)));
                }
            }
            if (blankFields != null) {
                for (String key : blankFields) {
                    String attr = entityAttr(key);
                    if (attr == null) {
                        continue;
                    }
                    fieldPreds.add(cb.or(
                            cb.isNull(root.get(attr)),
                            cb.equal(cb.trim(root.get(attr)), "")));
                }
            }
            if (fieldPreds.isEmpty()) {
                preds.add(cb.disjunction());
            } else {
                preds.addAll(fieldPreds);
            }
            return cb.and(preds.toArray(Predicate[]::new));
        };
    }

    private Map<String, String> resolveValues(List<String> matchFields, FieldSnapshot fields) {
        Map<String, String> out = new LinkedHashMap<>();
        if (fields == null) {
            return out;
        }
        for (String raw : matchFields) {
            String key = normalizeField(raw);
            if (key == null) {
                continue;
            }
            String val = switch (key) {
                case "tool_instance_id" -> blankToNull(fields.toolInstanceId());
                case "external_id" -> blankToNull(fields.externalId());
                case "vendor_vuln_id" -> blankToNull(fields.vendorVulnId());
                case "cve_id" -> blankToNull(fields.cveId());
                case "title" -> blankToNull(fields.title());
                case "fingerprint" -> blankToNull(fields.fingerprint());
                case "repo_branch" -> blankToNull(fields.sourceRepoBranch());
                default -> null;
            };
            if (val != null) {
                out.put(key, val);
            }
        }
        return out;
    }

    private static Long resolveScopeId(ScopeType scopeType, Long subsystemId, Long systemId, Long projectId) {
        if (scopeType == null) {
            return null;
        }
        return switch (scopeType) {
            case APP_SUBSYSTEM -> subsystemId;
            case APP_SYSTEM -> systemId;
            case PROJECT -> projectId;
        };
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

    private static String entityAttr(String fieldKey) {
        return switch (fieldKey) {
            case "external_id" -> "externalId";
            case "vendor_vuln_id" -> "vendorVulnId";
            case "cve_id" -> "cveId";
            case "title" -> "title";
            case "fingerprint" -> "fingerprint";
            case "repo_branch" -> "sourceRepoBranch";
            case "tool_instance_id" -> "toolInstanceId";
            default -> null;
        };
    }

    public static String fieldLabel(String fieldKey) {
        return switch (normalizeField(fieldKey) == null ? fieldKey : normalizeField(fieldKey)) {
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

    private static String buildConflictMessage(IngestSkipRule rule, Vulnerability existing) {
        List<String> labels = new ArrayList<>();
        if (rule.getMatchFields() != null) {
            for (String f : rule.getMatchFields()) {
                labels.add(fieldLabel(f));
            }
        }
        String fields = labels.isEmpty() ? "业务键" : String.join("、", labels);
        String scope = switch (rule.getScopeType()) {
            case APP_SUBSYSTEM -> "同系统模块";
            case APP_SYSTEM -> "同应用系统";
            case PROJECT -> "同项目";
        };
        return scope + "且同版本下" + fields + "均已存在，不允许重复添加（漏洞 #" + existing.getId() + "）";
    }

    private static String blankToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }
}
