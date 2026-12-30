package com.vuln.platform.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.StatsRefreshRequest;
import com.vuln.platform.domain.StatsRefreshState;
import com.vuln.platform.domain.SystemConfig;
import com.vuln.platform.domain.VulnListCount;
import com.vuln.platform.repository.StatsRefreshRequestRepository;
import com.vuln.platform.repository.StatsRefreshStateRepository;
import com.vuln.platform.repository.VulnListCountRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;

/**
 * 定时任务入口。上一轮没结束就跳过。不调用画像的按资产逐条 COUNT。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class StatsRefreshRunner {

    private static final int REQUEST_LIMIT = 20;
    private static final ZoneOffset OFFSET = ZoneOffset.ofHours(8);

    private final SystemConfigService systemConfigService;
    private final PostureSnapshotBuilder postureSnapshotBuilder;
    private final StatsRefreshRequestRepository requestRepository;
    private final StatsRefreshStateRepository stateRepository;
    private final VulnListCountRepository listCountRepository;
    private final EntityManager entityManager;
    private final ObjectMapper objectMapper;
    private final PlatformTransactionManager transactionManager;

    /**
     * row_number 从 1 起。第 0 页不记。第 1 页的起点是第 21 行，page_no = (rn - 1) / 20。
     * PostgreSQL 同一条 WITH 里 DELETE 和 INSERT 看不见对方，旧页起点还在就会撞主键。先删再插。
     * 两步在同一事务里，提交前别人仍看见上一轮。
     */
    static final String CLEAR_PAGE_START_SQL = "DELETE FROM vuln_list_page_start";

    static final String INSERT_PAGE_START_SQL = """
            INSERT INTO vuln_list_page_start (page_no, updated_at, vuln_id)
            SELECT ((rn - 1) / 20)::int, updated_at, id
            FROM (
                SELECT id, updated_at,
                       row_number() OVER (ORDER BY updated_at DESC, id DESC) AS rn
                FROM vulnerability
                WHERE deleted_at IS NULL
            ) scanned
            WHERE rn > 1 AND (rn - 1) % 20 = 0
            """;

    static final String COUNT_OPEN_SQL = """
            SELECT COUNT(*) FROM vulnerability WHERE deleted_at IS NULL
            """;

    @Transactional
    public void refreshPosture(String planCron) {
        SystemConfig cfg = systemConfigService.require();
        String cron = planCron == null || planCron.isBlank() ? cfg.getPostureSnapshotCron() : planCron;
        postureSnapshotBuilder.writeRanges("ALL", StatsScopeFilter.allAccess(), 0L, cron);
        List<StatsRefreshRequest> queued = requestRepository.findAll();
        int n = 0;
        for (StatsRefreshRequest request : queued) {
            if (n >= REQUEST_LIMIT) {
                break;
            }
            if ("ALL".equals(request.getScopeKey()) && (request.getProjectId() == null || request.getProjectId() == 0L)) {
                continue;
            }
            StatsScopeFilter scope = readScope(request.getScopeJson());
            long projectId = request.getProjectId() == null ? 0L : request.getProjectId();
            postureSnapshotBuilder.writeRanges(request.getScopeKey(), scope, projectId, cron);
            n++;
        }
        markSuccess(StatsRefreshState.POSTURE, cron);
    }

    public void refreshListCounts(String planCron) {
        SystemConfig cfg = systemConfigService.require();
        String cron = planCron == null || planCron.isBlank() ? cfg.getVulnListCountCron() : planCron;
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        tx.executeWithoutResult(status -> rebuildAll(cron));
        tx.executeWithoutResult(status -> refreshNarrowedCounts(cron));
    }

    private void rebuildAll(String cron) {
        entityManager.createNativeQuery(CLEAR_PAGE_START_SQL).executeUpdate();
        entityManager.createNativeQuery(INSERT_PAGE_START_SQL).executeUpdate();
        Object value = entityManager.createNativeQuery(COUNT_OPEN_SQL).getSingleResult();
        long total = value instanceof Number n ? n.longValue() : Long.parseLong(value.toString());
        saveCount("ALL", null, total, cron);
    }

    private void refreshNarrowedCounts(String cron) {
        for (VulnListCount row : listCountRepository.findAll()) {
            if ("ALL".equals(row.getScopeKey())) {
                continue;
            }
            StatsScopeFilter scope = readScope(row.getScopeJson());
            saveCount(row.getScopeKey(), row.getScopeJson(), count(scope), cron);
        }
        markSuccess(StatsRefreshState.LIST_COUNT, cron);
    }

    public void markSkip(String planCode) {
        StatsRefreshState state = stateRepository.findById(planCode).orElseGet(() -> {
            StatsRefreshState created = new StatsRefreshState();
            created.setPlanCode(planCode);
            return created;
        });
        state.setLastSkipAt(OffsetDateTime.now(OFFSET));
        state.setLastError("上一轮未结束，本轮跳过");
        stateRepository.save(state);
    }

    public void markError(String planCode, String message) {
        StatsRefreshState state = stateRepository.findById(planCode).orElseGet(() -> {
            StatsRefreshState created = new StatsRefreshState();
            created.setPlanCode(planCode);
            return created;
        });
        state.setLastErrorAt(OffsetDateTime.now(OFFSET));
        // 页面只留原因。完整语句仍由调度器记进日志。
        state.setLastError(message == null || message.isBlank() ? "这一轮没算完" : StatsPageError.forPage(message));
        stateRepository.save(state);
        log.warn("Stats refresh {} failed: {}", planCode, message);
    }

    private void markSuccess(String planCode, String cron) {
        StatsRefreshState state = stateRepository.findById(planCode).orElseGet(() -> {
            StatsRefreshState created = new StatsRefreshState();
            created.setPlanCode(planCode);
            return created;
        });
        state.setLastSuccessAt(OffsetDateTime.now(OFFSET));
        state.setLastSuccessCron(cron);
        state.setLastError(null);
        stateRepository.save(state);
    }

    private long count(StatsScopeFilter scope) {
        String sql = "SELECT COUNT(*) FROM vulnerability v WHERE v.deleted_at IS NULL" + scopeSql(scope);
        Query query = entityManager.createNativeQuery(sql);
        if (scope != null && !scope.all && !scope.assetEmpty()) {
            query.setParameter("pIds", orSentinel(scope.projectIds));
            query.setParameter("sIds", orSentinel(scope.appSystemIds));
            query.setParameter("mIds", orSentinel(scope.appSubsystemIds));
            query.setParameter("oIds", orSentinel(scope.orgUnitIds));
            if (!StatsScopeFilter.ids(scope.sourceTypeIds).isEmpty()) {
                query.setParameter("tIds", StatsScopeFilter.ids(scope.sourceTypeIds));
            }
        }
        Object value = query.getSingleResult();
        return value instanceof Number n ? n.longValue() : Long.parseLong(value.toString());
    }

    private void saveCount(String scopeKey, String scopeJson, long total, String cron) {
        VulnListCount row = listCountRepository.findById(scopeKey).orElseGet(VulnListCount::new);
        row.setScopeKey(scopeKey);
        row.setScopeJson(scopeJson);
        row.setTotalCount(total);
        row.setComputedAt(OffsetDateTime.now(OFFSET));
        row.setPlanCron(cron);
        listCountRepository.save(row);
    }

    private StatsScopeFilter readScope(String json) {
        if (json == null || json.isBlank()) {
            return StatsScopeFilter.allAccess();
        }
        try {
            return objectMapper.readValue(json, StatsScopeFilter.class);
        } catch (Exception ex) {
            StatsScopeFilter none = new StatsScopeFilter();
            none.all = false;
            return none;
        }
    }

    private static String scopeSql(StatsScopeFilter scope) {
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

    private static List<Long> orSentinel(List<Long> raw) {
        List<Long> ids = StatsScopeFilter.ids(raw);
        return ids.isEmpty() ? List.of(-1L) : ids;
    }
}
