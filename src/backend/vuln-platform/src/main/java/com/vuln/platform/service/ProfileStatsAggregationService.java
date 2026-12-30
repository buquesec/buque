package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.*;

@Slf4j
@Service
@RequiredArgsConstructor
public class ProfileStatsAggregationService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final EntityManager entityManager;
    private final VulnProfileSnapshotRepository snapshotRepository;
    private final VulnStatsDailyRepository statsDailyRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProfileStatsCache profileStatsCache;

    @Transactional
    public int refreshAllScopes(boolean writeDaily) {
        int n = 0;
        for (ProjectAsset p : projectAssetRepository.findAll()) {
            refreshScope(ScopeType.PROJECT, p.getId(), writeDaily);
            n++;
        }
        for (AppSystem s : appSystemRepository.findAll()) {
            refreshScope(ScopeType.APP_SYSTEM, s.getId(), writeDaily);
            n++;
        }
        for (AppSubsystem sub : appSubsystemRepository.findAll()) {
            refreshScope(ScopeType.APP_SUBSYSTEM, sub.getId(), writeDaily);
            n++;
        }
        profileStatsCache.invalidateAll();
        log.info("Profile stats refreshed for {} scopes (writeDaily={})", n, writeDaily);
        return n;
    }

    @Transactional
    public VulnProfileSnapshot refreshScope(ScopeType scopeType, Long scopeId, boolean writeDaily) {
        Metrics m = computeMetrics(scopeType, scopeId);
        List<Map<String, Object>> share = computeShare(scopeType, scopeId);

        OffsetDateTime now = OffsetDateTime.now();
        VulnProfileSnapshot snap = snapshotRepository.findByScopeTypeAndScopeId(scopeType, scopeId)
                .orElseGet(VulnProfileSnapshot::new);
        snap.setScopeType(scopeType);
        snap.setScopeId(scopeId);
        snap.setTotalCount(m.total);
        snap.setPendingCount(m.pending);
        snap.setCriticalCount(m.critical);
        snap.setHighCount(m.high);
        snap.setMediumCount(m.medium);
        snap.setLowCount(m.low);
        snap.setNewCount30d(m.new30d);
        snap.setBaselineCount(m.baseline);
        snap.setWhitelistCount(0);
        snap.setShareJson(share);
        snap.setComputedAt(now);
        snap = snapshotRepository.save(snap);

        if (writeDaily) {
            upsertDaily(scopeType, scopeId, m, now);
        }

        profileStatsCache.invalidate(scopeType, scopeId);
        return snap;
    }

    private void upsertDaily(ScopeType scopeType, Long scopeId, Metrics m, OffsetDateTime now) {
        LocalDate today = LocalDate.now(ZONE);
        VulnStatsDaily row = statsDailyRepository
                .findByScopeTypeAndScopeIdAndStatDate(scopeType, scopeId, today)
                .orElseGet(VulnStatsDaily::new);
        boolean isNew = row.getId() == null;
        row.setScopeType(scopeType);
        row.setScopeId(scopeId);
        row.setStatDate(today);
        row.setNewCount(clampInt(m.newToday));
        row.setTotalCount(clampInt(m.total));
        row.setPendingCount(clampInt(m.pending));
        row.setBaselineCount(clampInt(m.baseline));
        row.setCriticalCount(clampInt(m.critical));
        row.setHighCount(clampInt(m.high));
        row.setMediumCount(clampInt(m.medium));
        row.setLowCount(clampInt(m.low));
        if (isNew) {
            row.setCreatedAt(now);
        }
        row.setUpdatedAt(now);
        statsDailyRepository.save(row);
    }

    private Metrics computeMetrics(ScopeType scopeType, Long scopeId) {
        String scopeCol = scopeColumn(scopeType);
        String sql = """
                SELECT
                  COUNT(*) AS total,
                  COUNT(*) FILTER (WHERE disposition_status = 'PENDING') AS pending,
                  COUNT(*) FILTER (WHERE UPPER(severity_level) = 'CRITICAL') AS critical,
                  COUNT(*) FILTER (WHERE UPPER(severity_level) = 'HIGH') AS high,
                  COUNT(*) FILTER (WHERE UPPER(severity_level) = 'MEDIUM') AS medium,
                  COUNT(*) FILTER (WHERE UPPER(severity_level) = 'LOW') AS low,
                  COUNT(*) FILTER (WHERE created_at >= (NOW() - INTERVAL '30 days')) AS new_30d,
                  COUNT(*) FILTER (WHERE created_at < (NOW() - INTERVAL '30 days')) AS baseline,
                  COUNT(*) FILTER (WHERE created_at >= date_trunc('day', NOW() AT TIME ZONE 'Asia/Shanghai')
                                         AT TIME ZONE 'Asia/Shanghai') AS new_today
                FROM vulnerability
                WHERE %s = :scopeId
                  AND deleted_at IS NULL
                """.formatted(scopeCol);

        Query q = entityManager.createNativeQuery(sql);
        q.setParameter("scopeId", scopeId);
        Object[] row = (Object[]) q.getSingleResult();
        return new Metrics(
                toLong(row[0]),
                toLong(row[1]),
                toLong(row[2]),
                toLong(row[3]),
                toLong(row[4]),
                toLong(row[5]),
                toLong(row[6]),
                toLong(row[7]),
                toLong(row[8])
        );
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> computeShare(ScopeType scopeType, Long scopeId) {
        if (scopeType == ScopeType.PROJECT) {
            return computeProjectShare(scopeId);
        }
        if (scopeType != ScopeType.APP_SYSTEM) {
            return List.of();
        }
        List<AppSubsystem> subs = appSubsystemRepository.findByAppSystemId(scopeId);
        if (subs.isEmpty()) {
            return List.of();
        }
        String sql = """
                SELECT app_subsystem_id, COUNT(*) AS cnt
                FROM vulnerability
                WHERE app_system_id = :scopeId AND app_subsystem_id IS NOT NULL
                  AND deleted_at IS NULL
                GROUP BY app_subsystem_id
                """;
        Query q = entityManager.createNativeQuery(sql);
        q.setParameter("scopeId", scopeId);
        List<Object[]> rows = q.getResultList();
        Map<Long, Long> bySub = new HashMap<>();
        long total = 0;
        for (Object[] r : rows) {
            Long sid = toLong(r[0]);
            long cnt = toLong(r[1]);
            bySub.put(sid, cnt);
            total += cnt;
        }
        if (total == 0) {
            return List.of();
        }
        List<Map<String, Object>> share = new ArrayList<>();
        for (AppSubsystem sub : subs) {
            long cnt = bySub.getOrDefault(sub.getId(), 0L);
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", sub.getId());
            item.put("type", "APP_SUBSYSTEM");
            item.put("name", sub.getName());
            item.put("count", cnt);
            item.put("percent", Math.round(cnt * 100.0 / total));
            share.add(item);
        }
        share.sort((a, b) -> Long.compare(
                ((Number) b.get("count")).longValue(),
                ((Number) a.get("count")).longValue()));
        return share;
    }

    /** 项目快照份额：仅 project_asset_id 命中的漏洞 */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> computeProjectShare(Long projectId) {
        String sql = """
                SELECT app_system_id, COUNT(*) AS cnt
                FROM vulnerability
                WHERE project_asset_id = :projectId
                  AND deleted_at IS NULL
                  AND app_system_id IS NOT NULL
                GROUP BY app_system_id
                """;
        Query q = entityManager.createNativeQuery(sql);
        q.setParameter("projectId", projectId);
        List<Object[]> rows = q.getResultList();
        if (rows.isEmpty()) {
            return List.of();
        }
        long total = 0;
        Map<Long, Long> bySys = new LinkedHashMap<>();
        for (Object[] r : rows) {
            long cnt = toLong(r[1]);
            bySys.put(toLong(r[0]), cnt);
            total += cnt;
        }
        Map<Long, AppSystem> systems = appSystemRepository.findAllById(bySys.keySet()).stream()
                .collect(java.util.stream.Collectors.toMap(AppSystem::getId, s -> s, (a, b) -> a));
        List<Map<String, Object>> share = new ArrayList<>();
        for (Map.Entry<Long, Long> e : bySys.entrySet()) {
            AppSystem sys = systems.get(e.getKey());
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", e.getKey());
            item.put("type", "APP_SYSTEM");
            item.put("name", sys != null ? sys.getName() : ("应用#" + e.getKey()));
            item.put("count", e.getValue());
            item.put("percent", Math.round(e.getValue() * 100.0 / total));
            share.add(item);
        }
        share.sort((a, b) -> Long.compare(
                ((Number) b.get("count")).longValue(),
                ((Number) a.get("count")).longValue()));
        return share;
    }

    private static String scopeColumn(ScopeType scopeType) {
        return switch (scopeType) {
            case PROJECT -> "project_asset_id";
            case APP_SYSTEM -> "app_system_id";
            case APP_SUBSYSTEM -> "app_subsystem_id";
        };
    }

    private static long toLong(Object v) {
        if (v == null) {
            return 0L;
        }
        if (v instanceof Number n) {
            return n.longValue();
        }
        return Long.parseLong(v.toString());
    }

    private static int clampInt(long v) {
        if (v > Integer.MAX_VALUE) {
            return Integer.MAX_VALUE;
        }
        if (v < 0) {
            return 0;
        }
        return (int) v;
    }

    private record Metrics(
            long total,
            long pending,
            long critical,
            long high,
            long medium,
            long low,
            long new30d,
            long baseline,
            long newToday
    ) {}
}
