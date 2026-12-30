package com.vuln.platform.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.domain.VulnTagRel;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.util.SeverityLevels;
import jakarta.persistence.EntityManager;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Order;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.interceptor.TransactionAspectSupport;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * 漏洞列表的白名单筛选。同一字段可以出现多次，每一行都参与并且；未知字段直接拒绝。
 */
@Service
@RequiredArgsConstructor
public class VulnQueryService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final VulnerabilityRepository vulnerabilityRepository;
    private final VptModelService vptModelService;
    private final ObjectMapper objectMapper;
    private final EntityManager entityManager;

    public Page<Vulnerability> search(DataScopeService.EffectiveScope scope, String keyword,
                                      List<Cond> conditions, Pageable pageable) {
        return vulnerabilityRepository.findAll(specification(scope, keyword, conditions), pageable);
    }

    /** 只要当前页，不附带 COUNT。列表总数另算。 */
    public List<Vulnerability> findContent(DataScopeService.EffectiveScope scope, String keyword,
                                           List<Cond> conditions, Pageable pageable) {
        Specification<Vulnerability> spec = specification(scope, keyword, conditions);
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Vulnerability> cq = cb.createQuery(Vulnerability.class);
        Root<Vulnerability> root = cq.from(Vulnerability.class);
        Predicate predicate = spec.toPredicate(root, cq, cb);
        if (predicate != null) {
            cq.where(predicate);
        }
        if (pageable.getSort().isSorted()) {
            List<Order> orders = new ArrayList<>();
            for (org.springframework.data.domain.Sort.Order order : pageable.getSort()) {
                orders.add(order.isAscending() ? cb.asc(root.get(order.getProperty())) : cb.desc(root.get(order.getProperty())));
            }
            cq.orderBy(orders);
        }
        return entityManager.createQuery(cq)
                .setFirstResult((int) pageable.getOffset())
                .setMaxResults(pageable.getPageSize())
                .getResultList();
    }

    /**
     * 倒序翻到末页时，OFFSET 会把索引从头扫到尾。总数已知且页码过半时，从更新时间升序的另一头取同样几行，再倒回列表要的倒序。
     */
    public List<Vulnerability> findContentFromEnd(DataScopeService.EffectiveScope scope, String keyword,
                                                  List<Cond> conditions, long ascOffset, int limit) {
        if (limit <= 0 || ascOffset < 0) {
            return List.of();
        }
        Specification<Vulnerability> spec = specification(scope, keyword, conditions);
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Vulnerability> cq = cb.createQuery(Vulnerability.class);
        Root<Vulnerability> root = cq.from(Vulnerability.class);
        Predicate predicate = spec.toPredicate(root, cq, cb);
        if (predicate != null) {
            cq.where(predicate);
        }
        cq.orderBy(cb.asc(root.get("updatedAt")), cb.asc(root.get("id")));
        List<Vulnerability> rows = entityManager.createQuery(cq)
                .setFirstResult((int) ascOffset)
                .setMaxResults(limit)
                .getResultList();
        Collections.reverse(rows);
        return rows;
    }

    /** 从记下的那一行往更旧的方向取一页。起点自己算本页第一行。只用于没筛选的全库列表。 */
    public List<Vulnerability> findFromAnchor(OffsetDateTime updatedAt, long vulnId, int limit) {
        if (limit <= 0 || updatedAt == null) {
            return List.of();
        }
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Vulnerability> cq = cb.createQuery(Vulnerability.class);
        Root<Vulnerability> root = cq.from(Vulnerability.class);
        Predicate open = cb.isNull(root.get("deletedAt"));
        Predicate atAnchor = cb.and(
                cb.equal(root.get("updatedAt"), updatedAt),
                cb.lessThanOrEqualTo(root.get("id"), vulnId));
        cq.where(open, cb.or(cb.lessThan(root.get("updatedAt"), updatedAt), atAnchor));
        cq.orderBy(cb.desc(root.get("updatedAt")), cb.desc(root.get("id")));
        return entityManager.createQuery(cq).setMaxResults(limit).getResultList();
    }

    /** 筛选后的精确条数。超过秒数就放弃，调用方先返回行。超时会使当前事务失败，单独开事务调用。 */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<Long> countWithin(DataScopeService.EffectiveScope scope, String keyword,
                                      List<Cond> conditions, int seconds) {
        entityManager.createNativeQuery("SET LOCAL statement_timeout = '" + seconds + "s'").executeUpdate();
        Specification<Vulnerability> spec = specification(scope, keyword, conditions);
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Long> cq = cb.createQuery(Long.class);
        Root<Vulnerability> root = cq.from(Vulnerability.class);
        cq.select(cb.count(root));
        Predicate predicate = spec.toPredicate(root, cq, cb);
        if (predicate != null) {
            cq.where(predicate);
        }
        try {
            return Optional.of(entityManager.createQuery(cq).getSingleResult());
        } catch (RuntimeException ex) {
            if (isTimeout(ex)) {
                TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
                return Optional.empty();
            }
            throw ex;
        }
    }

    private static boolean isTimeout(Throwable ex) {
        Throwable cursor = ex;
        while (cursor != null) {
            String message = cursor.getMessage();
            if (message != null && message.toLowerCase(Locale.ROOT).contains("statement timeout")) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    public List<Cond> parse(Object raw) {
        if (raw == null) {
            return List.of();
        }
        try {
            if (raw instanceof String text) {
                if (text.isBlank()) {
                    return List.of();
                }
                return objectMapper.readValue(text, new TypeReference<List<Cond>>() {
                });
            }
            return objectMapper.convertValue(raw, new TypeReference<List<Cond>>() {
            });
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "筛选条件格式无效");
        }
    }

    public Specification<Vulnerability> specification(DataScopeService.EffectiveScope scope, String keyword,
                                                      List<Cond> conditions) {
        String kw = keyword == null ? "" : keyword.trim();
        List<Cond> active = conditions == null ? List.of() : conditions;
        OffsetDateTime now = OffsetDateTime.now();
        return (root, query, cb) -> {
            List<Predicate> parts = new ArrayList<>();
            parts.add(cb.isNull(root.get("deletedAt")));
            parts.add(scopePredicate(scope, root, cb));
            if (!kw.isEmpty()) {
                String pattern = likePattern(kw);
                parts.add(cb.or(
                        cb.like(cb.lower(root.get("title")), pattern, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("vendorVulnId"), "")), pattern, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("vulnNo"), "")), pattern, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("cveId"), "")), pattern, '\\')
                ));
            }
            boolean stockExempt = false;
            boolean excludeExempt = false;
            for (Cond cond : active) {
                if (cond == null || cond.field == null || cond.field.isBlank()) {
                    continue;
                }
                if ("stockExempt".equals(cond.field.trim())) {
                    stockExempt = true;
                    continue;
                }
                Predicate predicate = conditionPredicate(root, query, cb, cond, now);
                if (predicate != null) {
                    parts.add(predicate);
                }
                if (shouldExcludeExempt(cond)) {
                    excludeExempt = true;
                }
            }
            if (stockExempt) {
                parts.add(cb.isFalse(root.get("inBaseline")));
                parts.add(cb.not(effectiveWhitelist(root, cb, now)));
            } else if (excludeExempt && !explicitlyIncludesExempt(active)) {
                parts.add(cb.and(
                        cb.isFalse(root.get("inBaseline")),
                        cb.not(stableWhitelist(root, cb, now))
                ));
            }
            return cb.and(parts.toArray(Predicate[]::new));
        };
    }

    private Predicate scopePredicate(DataScopeService.EffectiveScope scope, Root<Vulnerability> root, CriteriaBuilder cb) {
        if (scope.all()) {
            return cb.conjunction();
        }
        Predicate assets = cb.or(
                root.get("projectAssetId").in(emptyIds(scope.projectIds())),
                root.get("appSystemId").in(emptyIds(scope.appSystemIds())),
                root.get("appSubsystemId").in(emptyIds(scope.appSubsystemIds())),
                root.get("orgUnitId").in(emptyIds(scope.orgUnitIds()))
        );
        if (scope.sourceTypeIds() == null || scope.sourceTypeIds().isEmpty()) {
            return assets;
        }
        return cb.and(assets, root.get("sourceTypeId").in(scope.sourceTypeIds()));
    }

    private Predicate conditionPredicate(Root<Vulnerability> root, jakarta.persistence.criteria.CriteriaQuery<?> query,
                                         CriteriaBuilder cb, Cond cond, OffsetDateTime now) {
        String field = cond.field.trim();
        String op = cond.op == null ? "" : cond.op.trim().toLowerCase(Locale.ROOT);
        return switch (field) {
            case "severity" -> enumPredicate(cb, texts(cond.value), op, code -> severityOne(root, cb, code));
            case "vptLevel" -> enumPredicate(cb, texts(cond.value), op, code -> vptLevelOne(root, cb, code));
            case "dispositionStatus" -> enumPredicate(cb, texts(cond.value), op, code -> dispositionOne(root, cb, code));
            case "inBaseline" -> booleanPredicate(root, cb, "inBaseline", texts(cond.value), op);
            case "whitelisted" -> whitelistPredicate(root, cb, texts(cond.value), op, now);
            case "regulatory" -> booleanPredicate(root, cb, "regulatory", texts(cond.value), op);
            case "regulatorySource" -> stringSetPredicate(root, cb, "regulatorySource", texts(cond.value), op);
            case "appSystemId" -> longSetPredicate(root, cb, "appSystemId", texts(cond.value), op);
            case "projectAssetId" -> longSetPredicate(root, cb, "projectAssetId", texts(cond.value), op);
            case "appSubsystemId" -> longSetPredicate(root, cb, "appSubsystemId", texts(cond.value), op);
            case "toolInstanceId" -> stringSetPredicate(root, cb, "toolInstanceId", texts(cond.value), op);
            case "updatedAt" -> timePredicate(root, cb, "updatedAt", op, firstText(cond.value));
            case "createdAt" -> timePredicate(root, cb, "createdAt", op, firstText(cond.value));
            case "title" -> titlePredicate(root, cb, op, firstText(cond.value));
            case "cveId", "vulnType", "location" -> textPredicate(root, cb, field, op, firstText(cond.value));
            case "tagId" -> tagPredicate(root, query, cb, texts(cond.value), op);
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的筛选字段");
        };
    }

    private Predicate tagPredicate(Root<Vulnerability> root, jakarta.persistence.criteria.CriteriaQuery<?> query,
                                   CriteriaBuilder cb, List<String> values, String op) {
        if (values.isEmpty()) {
            return null;
        }
        if (!"in".equals(op) && !"not_in".equals(op)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标签筛选只支持属于或不属于");
        }
        List<Long> ids = new ArrayList<>();
        for (String value : values) {
            try {
                ids.add(Long.valueOf(value));
            } catch (NumberFormatException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标签筛选值无效");
            }
        }
        var sq = query.subquery(Long.class);
        var rel = sq.from(VulnTagRel.class);
        sq.select(rel.get("vulnId")).where(rel.get("tagId").in(ids));
        Predicate hit = root.get("id").in(sq);
        return "not_in".equals(op) ? cb.not(hit) : hit;
    }

    private Predicate vptLevelOne(Root<Vulnerability> root, CriteriaBuilder cb, String code) {
        if ("NONE".equalsIgnoreCase(code)) {
            return cb.or(cb.isNull(root.get("vptLevel")), cb.equal(root.get("vptLevel"), ""));
        }
        return cb.equal(root.get("vptLevel"), code.toUpperCase(Locale.ROOT));
    }

    private Predicate severityOne(Root<Vulnerability> root, CriteriaBuilder cb, String code) {
        List<String> forms = "HIGH_PLUS".equalsIgnoreCase(code)
                ? SeverityLevels.highPlusForms()
                : SeverityLevels.storedForms(code);
        if (forms.isEmpty()) {
            return cb.disjunction();
        }
        return cb.upper(root.get("severityLevel")).in(forms);
    }

    private Predicate dispositionOne(Root<Vulnerability> root, CriteriaBuilder cb, String code) {
        String c = code.toLowerCase(Locale.ROOT);
        var status = cb.lower(root.get("dispositionStatus"));
        if ("false_positive".equals(c)) {
            return cb.or(cb.isTrue(root.get("falsePositiveMark")), cb.equal(status, "false_positive"));
        }
        if ("accepted".equals(c)) {
            return cb.or(cb.isTrue(root.get("riskAcceptedMark")), cb.equal(status, "accepted"));
        }
        if ("open".equals(c)) {
            return cb.not(status.in("closed", "false_positive", "accepted"));
        }
        return cb.equal(status, c);
    }

    private Predicate enumPredicate(CriteriaBuilder cb, List<String> values, String op,
                                    java.util.function.Function<String, Predicate> one) {
        if (values.isEmpty()) {
            return null;
        }
        if (!"in".equals(op) && !"not_in".equals(op)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举筛选只支持属于或不属于");
        }
        Predicate combined = one.apply(values.get(0));
        for (int i = 1; i < values.size(); i++) {
            combined = cb.or(combined, one.apply(values.get(i)));
        }
        return "not_in".equals(op) ? cb.not(combined) : combined;
    }

    private Predicate booleanPredicate(Root<Vulnerability> root, CriteriaBuilder cb, String attr,
                                       List<String> values, String op) {
        if (values.isEmpty()) {
            return null;
        }
        if (!"in".equals(op) && !"not_in".equals(op)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举筛选只支持属于或不属于");
        }
        boolean wantTrue = values.stream().anyMatch(v -> "true".equalsIgnoreCase(v) || "是".equals(v));
        boolean wantFalse = values.stream().anyMatch(v -> "false".equalsIgnoreCase(v) || "否".equals(v));
        if ("not_in".equals(op)) {
            boolean t = wantTrue;
            wantTrue = wantFalse;
            wantFalse = t;
            if (values.stream().anyMatch(v -> "true".equalsIgnoreCase(v) || "是".equals(v))
                    && values.stream().anyMatch(v -> "false".equalsIgnoreCase(v) || "否".equals(v))) {
                return cb.disjunction();
            }
        }
        if (wantTrue && wantFalse) {
            return cb.conjunction();
        }
        if (wantTrue) {
            return cb.isTrue(root.get(attr));
        }
        if (wantFalse) {
            return cb.isFalse(root.get(attr));
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举值无效");
    }

    private Predicate whitelistPredicate(Root<Vulnerability> root, CriteriaBuilder cb, List<String> values,
                                         String op, OffsetDateTime now) {
        if (values.isEmpty()) {
            return null;
        }
        Predicate effective = effectiveWhitelist(root, cb, now);
        boolean wantTrue = values.stream().anyMatch(v -> "true".equalsIgnoreCase(v));
        boolean wantFalse = values.stream().anyMatch(v -> "false".equalsIgnoreCase(v));
        if ("not_in".equals(op)) {
            if (wantTrue && wantFalse) {
                return cb.disjunction();
            }
            if (wantTrue) {
                return cb.not(effective);
            }
            if (wantFalse) {
                return effective;
            }
        } else if ("in".equals(op)) {
            if (wantTrue && wantFalse) {
                return cb.conjunction();
            }
            if (wantTrue) {
                return effective;
            }
            if (wantFalse) {
                return cb.not(effective);
            }
        } else {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举筛选只支持属于或不属于");
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举值无效");
    }

    private Predicate effectiveWhitelist(Root<Vulnerability> root, CriteriaBuilder cb, OffsetDateTime now) {
        return cb.and(
                cb.isTrue(root.get("whitelisted")),
                cb.or(
                        cb.isNull(root.get("whitelistExpiresAt")),
                        cb.greaterThan(root.get("whitelistExpiresAt"), now)
                )
        );
    }

    /** 永久白名单，或到期日还在临期窗口之外。这些继续从待办里拿掉。 */
    private Predicate stableWhitelist(Root<Vulnerability> root, CriteriaBuilder cb, OffsetDateTime now) {
        int days = Math.max(0, vptModelService.current().getWhitelistSoonDays());
        OffsetDateTime until = now.plusDays(days);
        return cb.and(
                cb.isTrue(root.get("whitelisted")),
                cb.or(
                        cb.isNull(root.get("whitelistExpiresAt")),
                        cb.greaterThan(root.get("whitelistExpiresAt"), until)
                )
        );
    }

    private Predicate stringSetPredicate(Root<Vulnerability> root, CriteriaBuilder cb, String attr,
                                         List<String> values, String op) {
        if (values.isEmpty()) {
            return null;
        }
        if ("in".equals(op)) {
            return root.get(attr).in(values);
        }
        if ("not_in".equals(op)) {
            return cb.or(cb.isNull(root.get(attr)), cb.not(root.get(attr).in(values)));
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举筛选只支持属于或不属于");
    }

    private Predicate longSetPredicate(Root<Vulnerability> root, CriteriaBuilder cb, String attr,
                                       List<String> values, String op) {
        if (values.isEmpty()) {
            return null;
        }
        List<Long> ids = new ArrayList<>();
        for (String value : values) {
            try {
                ids.add(Long.valueOf(value));
            } catch (NumberFormatException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "筛选值不是有效编号");
            }
        }
        if ("in".equals(op)) {
            return root.get(attr).in(ids);
        }
        if ("not_in".equals(op)) {
            return cb.or(cb.isNull(root.get(attr)), cb.not(root.get(attr).in(ids)));
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举筛选只支持属于或不属于");
    }

    private Predicate textPredicate(Root<Vulnerability> root, CriteriaBuilder cb, String attr, String op, String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        if (!"contains".equals(op) && !"not_contains".equals(op)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "文本筛选只支持包含或不包含");
        }
        Predicate like = cb.like(cb.lower(cb.coalesce(root.get(attr), "")), likePattern(text), '\\');
        return "contains".equals(op) ? like : cb.not(like);
    }

    private Predicate titlePredicate(Root<Vulnerability> root, CriteriaBuilder cb, String op, String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        if (!"eq".equals(op)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标题筛选只支持等于");
        }
        return cb.equal(root.get("title"), text);
    }

    private Predicate timePredicate(Root<Vulnerability> root, CriteriaBuilder cb, String field, String op, String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        LocalDate day;
        try {
            day = LocalDate.parse(text.length() > 10 ? text.substring(0, 10) : text);
        } catch (DateTimeParseException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "时间请用 yyyy-MM-dd");
        }
        if ("gt".equals(op) || "gte".equals(op)) {
            OffsetDateTime bound = ("gt".equals(op) ? day.plusDays(1) : day).atStartOfDay(ZONE).toOffsetDateTime();
            return cb.greaterThanOrEqualTo(root.get(field), bound);
        }
        if ("lt".equals(op)) {
            return cb.lessThan(root.get(field), day.atStartOfDay(ZONE).toOffsetDateTime());
        }
        if ("lte".equals(op)) {
            return cb.lessThan(root.get(field), day.plusDays(1).atStartOfDay(ZONE).toOffsetDateTime());
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "时间筛选只支持大于或小于");
    }

    private static boolean shouldExcludeExempt(Cond cond) {
        if (cond == null || !"dispositionStatus".equals(cond.field)) {
            return false;
        }
        if (cond.op == null || !"in".equalsIgnoreCase(cond.op.trim())) {
            return false;
        }
        for (String value : texts(cond.value)) {
            String c = value.toLowerCase(Locale.ROOT);
            if ("pending".equals(c) || "open".equals(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean explicitlyIncludesExempt(List<Cond> conditions) {
        for (Cond cond : conditions) {
            if (cond == null || cond.op == null || !"in".equalsIgnoreCase(cond.op.trim())) {
                continue;
            }
            if (!"inBaseline".equals(cond.field) && !"whitelisted".equals(cond.field)) {
                continue;
            }
            for (String value : texts(cond.value)) {
                if ("true".equalsIgnoreCase(value)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<String> texts(JsonNode value) {
        if (value == null || value.isNull()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        if (value.isArray()) {
            value.forEach(node -> addText(out, node));
        } else {
            addText(out, value);
        }
        return out;
    }

    private static void addText(List<String> out, JsonNode node) {
        if (node == null || node.isNull()) {
            return;
        }
        String text = node.asText("").trim();
        if (!text.isEmpty()) {
            out.add(text);
        }
    }

    private static String firstText(JsonNode value) {
        List<String> texts = texts(value);
        return texts.isEmpty() ? null : texts.get(0);
    }

    private static Collection<Long> emptyIds(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of(-1L);
        }
        return ids;
    }

    private static String likePattern(String raw) {
        String escaped = raw.toLowerCase(Locale.ROOT)
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
        return "%" + escaped + "%";
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Cond {
        public String field;
        public String op;
        public JsonNode value;
    }
}
