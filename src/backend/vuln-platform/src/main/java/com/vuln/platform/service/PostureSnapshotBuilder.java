package com.vuln.platform.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.VulnPostureSnapshot;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.VulnPostureSnapshotRepository;
import com.vuln.platform.web.dto.PostureOverviewDto;
import com.vuln.platform.web.dto.PostureOverviewDto.Kpis;
import com.vuln.platform.web.dto.PostureOverviewDto.NameRank;
import com.vuln.platform.web.dto.PostureOverviewDto.Series3;
import com.vuln.platform.web.dto.PostureOverviewDto.SeriesHigh;
import com.vuln.platform.web.dto.PostureOverviewDto.SystemTop;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.DayOfWeek;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.TemporalAdjusters;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 一轮写出近 7/30/90 天的态势整包。全局用少数几条汇总，不按项目循环。
 * 打开页面不走这里。
 */
@Service
@RequiredArgsConstructor
public class PostureSnapshotBuilder {

    private static final ZoneOffset OFFSET = ZoneOffset.ofHours(8);
    private static final DateTimeFormatter DAY_FMT = DateTimeFormatter.ofPattern("MM-dd");
    private static final DateTimeFormatter AT_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm");
    private static final String EXEMPT = """
            v.in_baseline = FALSE
            AND (v.is_whitelisted = FALSE
                 OR (v.whitelist_expires_at IS NOT NULL AND v.whitelist_expires_at <= NOW()))
            """;
    private static final String OPEN = "UPPER(v.disposition_status) NOT IN ('CLOSED','FALSE_POSITIVE','ACCEPTED') AND " + EXEMPT;
    private static final String PENDING = "UPPER(v.disposition_status) = 'PENDING' AND " + EXEMPT;
    private static final String HIGH = "UPPER(v.severity_level) IN ('CRITICAL','HIGH','BLOCKER','MAJOR','严重','超危','高危','高')";
    private static final String CRIT = "UPPER(v.severity_level) IN ('CRITICAL','BLOCKER','严重','超危')";
    private static final String HIGH_ONLY = "UPPER(v.severity_level) IN ('HIGH','MAJOR','高危','高')";

    private final EntityManager entityManager;
    private final VulnPostureSnapshotRepository snapshotRepository;
    private final AppSystemRepository appSystemRepository;
    private final ObjectMapper objectMapper;

    @Transactional
    public void writeRanges(String scopeKey, StatsScopeFilter scope, long projectId, String planCron) {
        LocalDate today = LocalDate.now(StatsCron.ZONE);
        OffsetDateTime toEx = today.plusDays(1).atStartOfDay().atOffset(OFFSET);
        OffsetDateTime from90 = today.minusDays(89).atStartOfDay().atOffset(OFFSET);
        Map<LocalDate, long[]> opened = dayCounts("created_at", from90, toEx, scope, projectId);
        Map<LocalDate, long[]> closed = dayCounts("closed_at", from90, toEx, scope, projectId);
        long[] kpi = kpiRow(scope, projectId);
        long regOverdue = regulatoryOverdue(scope, projectId);
        long woOverdue = workOrders(scope, projectId, today.minusDays(7).atStartOfDay().atOffset(OFFSET), false);
        long woPending = workOrders(scope, projectId, null, true);
        long gateFail = gateFail(scope, projectId, today.minusDays(6).atStartOfDay().atOffset(OFFSET), toEx);
        List<SystemTop> tops = systemTop(scope, projectId);
        List<NameRank> names = nameRank(scope, projectId);
        OffsetDateTime now = OffsetDateTime.now(OFFSET);
        for (String range : List.of("7d", "30d", "90d")) {
            PostureOverviewDto dto = assemble(range, today, projectId == 0 ? null : projectId, planCron, now,
                    kpi, regOverdue, woOverdue, woPending, gateFail, tops, names, opened, closed);
            save(scopeKey, range, projectId, planCron, now, dto);
        }
    }

    private PostureOverviewDto assemble(String range, LocalDate today, Long projectId, String planCron, OffsetDateTime now,
                                        long[] kpi, long regOverdue, long woOverdue, long woPending, long gateFail,
                                        List<SystemTop> tops, List<NameRank> names,
                                        Map<LocalDate, long[]> opened, Map<LocalDate, long[]> closed) {
        LocalDate from = switch (range) {
            case "7d" -> today.minusDays(6);
            case "90d" -> today.minusDays(89);
            default -> today.minusDays(29);
        };
        boolean daily = "7d".equals(range);
        List<LocalDate> buckets = daily ? days(from, today) : weeks(from, today);
        List<String> labels = buckets.stream().map(d -> d.format(DAY_FMT)).toList();
        List<Long> openSeries = sumBuckets(buckets, opened, 0, daily);
        List<Long> closeSeries = sumBuckets(buckets, closed, 0, daily);
        List<Long> highOpenSeries = sumBuckets(buckets, opened, 1, daily);
        List<Long> highCloseSeries = sumBuckets(buckets, closed, 1, daily);
        List<Long> critOpenSeries = sumBuckets(buckets, opened, 2, daily);
        List<Long> critCloseSeries = sumBuckets(buckets, closed, 2, daily);
        List<Long> highOnlyOpen = sumBuckets(buckets, opened, 3, daily);
        List<Long> highOnlyClose = sumBuckets(buckets, closed, 3, daily);
        long pending = kpi[0];
        List<Long> stock = reconstruct(pending, openSeries, closeSeries);
        long wow = stock.size() >= 2 ? pending - stock.get(stock.size() - 2) : 0L;
        return PostureOverviewDto.builder()
                .ready(true)
                .range("7d".equals(range) || "90d".equals(range) ? range : "30d")
                .from(from)
                .to(today)
                .projectId(projectId)
                .planCron(planCron)
                .computedAtText(now.atZoneSameInstant(StatsCron.ZONE).format(AT_FMT))
                .kpis(Kpis.builder()
                        .pending(pending)
                        .pendingWoW(wow)
                        .highOpen(kpi[1])
                        .criticalOpen(kpi[2])
                        .newCount(openSeries.stream().mapToLong(Long::longValue).sum())
                        .closedCount(closeSeries.stream().mapToLong(Long::longValue).sum())
                        .regulatoryOpen(kpi[3])
                        .regulatoryOverdue(regOverdue)
                        .workOrderOverdue(woOverdue)
                        .workOrderPendingApproval(woPending)
                        .gateFail(gateFail)
                        .build())
                .systemTop(tops)
                .stockTrend(Series3.builder().labels(labels).stock(stock).opened(openSeries).closed(closeSeries).build())
                .highNameRank(names)
                .highTrend(SeriesHigh.builder()
                        .labels(labels)
                        .criticalOpen(reconstruct(kpi[2], critOpenSeries, critCloseSeries))
                        .highOpen(reconstruct(kpi[4], highOnlyOpen, highOnlyClose))
                        .opened(highOpenSeries)
                        .closed(highCloseSeries)
                        .build())
                .build();
    }

    private long[] kpiRow(StatsScopeFilter scope, long projectId) {
        String sql = """
                SELECT
                  COUNT(*) FILTER (WHERE %s) AS pending,
                  COUNT(*) FILTER (WHERE %s AND %s) AS high_open,
                  COUNT(*) FILTER (WHERE %s AND %s) AS crit_open,
                  COUNT(*) FILTER (WHERE %s AND v.is_regulatory = TRUE) AS reg_open,
                  COUNT(*) FILTER (WHERE %s AND %s) AS high_only
                FROM vulnerability v
                WHERE v.deleted_at IS NULL
                """.formatted(PENDING, OPEN, HIGH, OPEN, CRIT, OPEN, OPEN, HIGH_ONLY)
                + scopeSql(scope) + projectSql();
        Object[] row = (Object[]) bind(entityManager.createNativeQuery(sql), scope, projectId).getSingleResult();
        return new long[]{n(row[0]), n(row[1]), n(row[2]), n(row[3]), n(row[4])};
    }

    /** 每天四列：全部、高危及以上、严重、仅高危。 */
    private Map<LocalDate, long[]> dayCounts(String column, OffsetDateTime from, OffsetDateTime toEx,
                                             StatsScopeFilter scope, long projectId) {
        String sql = """
                SELECT CAST((v.%s AT TIME ZONE 'Asia/Shanghai') AS date) AS d,
                       COUNT(*) AS all_cnt,
                       COUNT(*) FILTER (WHERE %s) AS high_cnt,
                       COUNT(*) FILTER (WHERE %s) AS crit_cnt,
                       COUNT(*) FILTER (WHERE %s) AS high_only_cnt
                FROM vulnerability v
                WHERE v.deleted_at IS NULL
                  AND v.%s >= :fromAt AND v.%s < :toEx
                """.formatted(column, HIGH, CRIT, HIGH_ONLY, column, column)
                + scopeSql(scope) + projectSql()
                + " GROUP BY 1";
        Query q = bind(entityManager.createNativeQuery(sql), scope, projectId);
        q.setParameter("fromAt", from);
        q.setParameter("toEx", toEx);
        Map<LocalDate, long[]> map = new HashMap<>();
        for (Object rowObj : q.getResultList()) {
            Object[] row = (Object[]) rowObj;
            if (row[0] == null) {
                continue;
            }
            LocalDate d = row[0] instanceof LocalDate ld ? ld : LocalDate.parse(String.valueOf(row[0]).substring(0, 10));
            map.put(d, new long[]{n(row[1]), n(row[2]), n(row[3]), n(row[4])});
        }
        return map;
    }

    private long regulatoryOverdue(StatsScopeFilter scope, long projectId) {
        String sql = """
                SELECT COUNT(*) FROM vulnerability v
                WHERE v.deleted_at IS NULL AND %s AND v.is_regulatory = TRUE
                  AND EXISTS (
                        SELECT 1 FROM regulatory_vuln_hit h
                        JOIN regulatory_vuln r ON r.id = h.regulatory_id
                        WHERE h.vulnerability_id = v.id
                          AND r.status = 'ACTIVE'
                          AND r.fix_deadline IS NOT NULL
                          AND r.fix_deadline < CURRENT_DATE
                  )
                """.formatted(OPEN) + scopeSql(scope) + projectSql();
        return n(bind(entityManager.createNativeQuery(sql), scope, projectId).getSingleResult());
    }

    private long workOrders(StatsScopeFilter scope, long projectId, OffsetDateTime overdueBefore, boolean pendingApproval) {
        String sql = """
                SELECT COUNT(DISTINCT w.id)
                FROM work_order w
                JOIN work_order_item i ON i.work_order_id = w.id AND i.active = TRUE
                JOIN vulnerability v ON v.id = i.vulnerability_id
                WHERE w.status = 'ACTIVE' AND v.deleted_at IS NULL
                  AND (:hasOverdue = 0 OR (w.created_at < :overdueBefore AND w.suspended = FALSE))
                  AND (:pendingOnly = 0 OR w.pending_approval_id IS NOT NULL)
                """ + scopeSql(scope) + projectSql();
        Query q = bind(entityManager.createNativeQuery(sql), scope, projectId);
        q.setParameter("hasOverdue", overdueBefore != null ? 1 : 0);
        q.setParameter("overdueBefore", overdueBefore != null ? overdueBefore : OffsetDateTime.parse("1970-01-01T00:00:00Z"));
        q.setParameter("pendingOnly", pendingApproval ? 1 : 0);
        return n(q.getSingleResult());
    }

    private long gateFail(StatsScopeFilter scope, long projectId, OffsetDateTime from, OffsetDateTime toEx) {
        String taskScope = "";
        if (scope != null && !scope.all) {
            if (scope.assetEmpty()) {
                taskScope = " AND FALSE ";
            } else {
                taskScope = """
                         AND (
                              t.project_asset_id IN (:pIds)
                              OR t.app_system_id IN (:sIds)
                              OR t.app_subsystem_id IN (:mIds)
                         )
                        """;
            }
        }
        String project = projectId > 0 ? " AND t.project_asset_id = :projectId " : "";
        String sql = """
                SELECT COUNT(*) FROM scan_task t
                WHERE t.gate_result = 'FAIL'
                  AND COALESCE(t.gate_evaluated_at, t.finished_at, t.created_at) >= :fromAt
                  AND COALESCE(t.gate_evaluated_at, t.finished_at, t.created_at) < :toEx
                """ + taskScope + project;
        Query q = entityManager.createNativeQuery(sql);
        q.setParameter("fromAt", from);
        q.setParameter("toEx", toEx);
        if (taskScope.contains(":pIds")) {
            q.setParameter("pIds", orSentinel(scope.projectIds));
            q.setParameter("sIds", orSentinel(scope.appSystemIds));
            q.setParameter("mIds", orSentinel(scope.appSubsystemIds));
        }
        if (projectId > 0) {
            q.setParameter("projectId", projectId);
        }
        return n(q.getSingleResult());
    }

    private List<SystemTop> systemTop(StatsScopeFilter scope, long projectId) {
        String sql = """
                SELECT v.app_system_id,
                       COUNT(*) FILTER (WHERE %s) AS pending,
                       COUNT(*) FILTER (WHERE %s AND %s) AS high
                FROM vulnerability v
                WHERE v.deleted_at IS NULL
                """.formatted(PENDING, OPEN, HIGH)
                + scopeSql(scope) + projectSql()
                + " GROUP BY v.app_system_id ORDER BY pending DESC, high DESC LIMIT 8";
        List<?> rows = bind(entityManager.createNativeQuery(sql), scope, projectId).getResultList();
        List<Long> ids = new ArrayList<>();
        for (Object rowObj : rows) {
            Object id = ((Object[]) rowObj)[0];
            if (id != null) {
                ids.add(n(id));
            }
        }
        Map<Long, String> names = new HashMap<>();
        if (!ids.isEmpty()) {
            for (AppSystem system : appSystemRepository.findAllById(ids)) {
                names.put(system.getId(), system.getName());
            }
        }
        List<SystemTop> out = new ArrayList<>();
        for (Object rowObj : rows) {
            Object[] row = (Object[]) rowObj;
            Long id = row[0] == null ? null : n(row[0]);
            out.add(SystemTop.builder()
                    .id(id)
                    .name(id == null ? "未挂应用系统" : names.getOrDefault(id, "应用#" + id))
                    .pending(n(row[1]))
                    .high(n(row[2]))
                    .build());
        }
        return out;
    }

    private List<NameRank> nameRank(StatsScopeFilter scope, long projectId) {
        String sql = """
                SELECT COALESCE(NULLIF(TRIM(v.title), ''), '未命名') AS name,
                       COUNT(*) AS open_cnt,
                       COUNT(*) FILTER (WHERE %s) AS crit_cnt
                FROM vulnerability v
                WHERE v.deleted_at IS NULL AND %s AND %s
                """.formatted(CRIT, OPEN, HIGH)
                + scopeSql(scope) + projectSql()
                + " GROUP BY 1 ORDER BY open_cnt DESC, crit_cnt DESC LIMIT 10";
        List<NameRank> out = new ArrayList<>();
        for (Object rowObj : bind(entityManager.createNativeQuery(sql), scope, projectId).getResultList()) {
            Object[] row = (Object[]) rowObj;
            long crit = n(row[2]);
            out.add(NameRank.builder()
                    .name(String.valueOf(row[0]))
                    .severity(crit > 0 ? "CRITICAL" : "HIGH")
                    .open(n(row[1]))
                    .build());
        }
        return out;
    }

    private void save(String scopeKey, String range, long projectId, String planCron, OffsetDateTime now, PostureOverviewDto dto) {
        try {
            VulnPostureSnapshot row = snapshotRepository
                    .findByScopeKeyAndRangeCodeAndProjectId(scopeKey, range, projectId)
                    .orElseGet(VulnPostureSnapshot::new);
            row.setScopeKey(scopeKey);
            row.setRangeCode(range);
            row.setProjectId(projectId);
            row.setPayload(objectMapper.writeValueAsString(dto));
            row.setComputedAt(now);
            row.setPlanCron(planCron);
            snapshotRepository.save(row);
        } catch (Exception ex) {
            throw new IllegalStateException("态势快照写不进去", ex);
        }
    }

    private String scopeSql(StatsScopeFilter scope) {
        if (scope == null || scope.all) {
            return "";
        }
        if (scope.assetEmpty()) {
            return " AND FALSE ";
        }
        String sql = """
                 AND (
                      v.project_asset_id IN (:pIds)
                      OR v.app_system_id IN (:sIds)
                      OR v.app_subsystem_id IN (:mIds)
                      OR v.org_unit_id IN (:oIds)
                 )
                """;
        if (StatsScopeFilter.ids(scope.sourceTypeIds).isEmpty()) {
            return sql;
        }
        return sql + " AND v.source_type_id IN (:tIds) ";
    }

    private static String projectSql() {
        return " AND (:hasProject = 0 OR v.project_asset_id = :projectId) ";
    }

    private Query bind(Query query, StatsScopeFilter scope, long projectId) {
        query.setParameter("hasProject", projectId > 0 ? 1 : 0);
        query.setParameter("projectId", projectId > 0 ? projectId : -1L);
        if (scope != null && !scope.all && !scope.assetEmpty()) {
            query.setParameter("pIds", orSentinel(scope.projectIds));
            query.setParameter("sIds", orSentinel(scope.appSystemIds));
            query.setParameter("mIds", orSentinel(scope.appSubsystemIds));
            query.setParameter("oIds", orSentinel(scope.orgUnitIds));
            if (!StatsScopeFilter.ids(scope.sourceTypeIds).isEmpty()) {
                query.setParameter("tIds", StatsScopeFilter.ids(scope.sourceTypeIds));
            }
        }
        return query;
    }

    private static List<Long> orSentinel(List<Long> raw) {
        List<Long> ids = StatsScopeFilter.ids(raw);
        return ids.isEmpty() ? List.of(-1L) : ids;
    }

    private static List<LocalDate> days(LocalDate from, LocalDate to) {
        List<LocalDate> list = new ArrayList<>();
        for (LocalDate d = from; !d.isAfter(to); d = d.plusDays(1)) {
            list.add(d);
        }
        return list;
    }

    private static List<LocalDate> weeks(LocalDate from, LocalDate to) {
        List<LocalDate> list = new ArrayList<>();
        for (LocalDate d = from.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY)); !d.isAfter(to); d = d.plusWeeks(1)) {
            list.add(d);
        }
        return list;
    }

    /** daily 时桶就是当天；按周时把这一周里的天加总。列下标见 dayCounts。 */
    private static List<Long> sumBuckets(List<LocalDate> buckets, Map<LocalDate, long[]> byDay, int column, boolean daily) {
        List<Long> out = new ArrayList<>();
        for (int i = 0; i < buckets.size(); i++) {
            LocalDate start = buckets.get(i);
            LocalDate end = daily ? start.plusDays(1) : (i + 1 < buckets.size() ? buckets.get(i + 1) : start.plusWeeks(1));
            long sum = 0;
            for (Map.Entry<LocalDate, long[]> e : byDay.entrySet()) {
                if (!e.getKey().isBefore(start) && e.getKey().isBefore(end)) {
                    sum += e.getValue()[column];
                }
            }
            out.add(sum);
        }
        return out;
    }

    private static List<Long> reconstruct(long current, List<Long> opened, List<Long> closed) {
        int n = opened.size();
        List<Long> stock = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            stock.add(0L);
        }
        if (n == 0) {
            return stock;
        }
        stock.set(n - 1, Math.max(current, 0));
        for (int i = n - 2; i >= 0; i--) {
            long next = stock.get(i + 1) - opened.get(i + 1) + closed.get(i + 1);
            stock.set(i, Math.max(next, 0));
        }
        return stock;
    }

    private static long n(Object v) {
        if (v == null) {
            return 0L;
        }
        if (v instanceof Number num) {
            return num.longValue();
        }
        return Long.parseLong(v.toString());
    }
}
