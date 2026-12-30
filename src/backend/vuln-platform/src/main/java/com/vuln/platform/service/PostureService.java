package com.vuln.platform.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.StatsRefreshRequest;
import com.vuln.platform.domain.VulnPostureSnapshot;
import com.vuln.platform.repository.StatsRefreshRequestRepository;
import com.vuln.platform.repository.VulnPostureSnapshotRepository;
import com.vuln.platform.service.DataScopeService.EffectiveScope;
import com.vuln.platform.web.dto.PostureOverviewDto;
import com.vuln.platform.web.dto.PostureOverviewDto.Kpis;
import com.vuln.platform.web.dto.PostureOverviewDto.Series3;
import com.vuln.platform.web.dto.PostureOverviewDto.SeriesHigh;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * 态势页只读快照。没有这一份时不现算，避免打开页面扫漏洞大表。
 */
@Service
@RequiredArgsConstructor
public class PostureService {

    private static final DateTimeFormatter AT_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm");

    private final DataScopeService dataScopeService;
    private final VulnPostureSnapshotRepository snapshotRepository;
    private final StatsRefreshRequestRepository requestRepository;
    private final ObjectMapper objectMapper;

    @Transactional
    public PostureOverviewDto overview(Long userId, String rangeRaw, Long projectId) {
        String range = normalizeRange(rangeRaw);
        EffectiveScope scope = dataScopeService.resolveForUser(userId);
        Long project = sanitizeProject(scope, projectId);
        long projectKey = project == null ? 0L : project;
        String scopeKey = StatsScopeKeys.key(scope);
        if (!"ALL".equals(scopeKey) || projectKey != 0L) {
            remember(scopeKey, projectKey, StatsScopeKeys.filter(scope));
        }
        return snapshotRepository.findByScopeKeyAndRangeCodeAndProjectId(scopeKey, range, projectKey)
                .map(this::fromRow)
                .orElseGet(() -> notReady(range, project, projectKey == 0L && "ALL".equals(scopeKey)
                        ? "还没有统计"
                        : "这个范围的统计还没有算好"));
    }

    private void remember(String scopeKey, long projectKey, StatsScopeFilter filter) {
        StatsRefreshRequest.Key key = new StatsRefreshRequest.Key();
        key.setScopeKey(scopeKey);
        key.setProjectId(projectKey);
        StatsRefreshRequest row = requestRepository.findById(key).orElseGet(StatsRefreshRequest::new);
        row.setScopeKey(scopeKey);
        row.setProjectId(projectKey);
        row.setScopeJson(StatsScopeKeys.json(objectMapper, filter));
        row.setRequestedAt(OffsetDateTime.now(StatsCron.ZONE));
        requestRepository.save(row);
    }

    private PostureOverviewDto fromRow(VulnPostureSnapshot row) {
        try {
            PostureOverviewDto dto = objectMapper.readValue(row.getPayload(), PostureOverviewDto.class);
            dto.setReady(true);
            dto.setEmptyMessage(null);
            dto.setPlanCron(row.getPlanCron());
            if (row.getComputedAt() != null) {
                dto.setComputedAtText(row.getComputedAt().atZoneSameInstant(StatsCron.ZONE).format(AT_FMT));
            }
            return dto;
        } catch (Exception ex) {
            return notReady(row.getRangeCode(), row.getProjectId() == 0L ? null : row.getProjectId(), "统计读不出来");
        }
    }

    private static PostureOverviewDto notReady(String range, Long projectId, String message) {
        return PostureOverviewDto.builder()
                .ready(false)
                .emptyMessage(message)
                .range(range)
                .projectId(projectId)
                .kpis(Kpis.builder().build())
                .systemTop(List.of())
                .highNameRank(List.of())
                .stockTrend(Series3.builder().labels(List.of()).stock(List.of()).opened(List.of()).closed(List.of()).build())
                .highTrend(SeriesHigh.builder().labels(List.of()).criticalOpen(List.of()).highOpen(List.of()).opened(List.of()).closed(List.of()).build())
                .build();
    }

    private Long sanitizeProject(EffectiveScope scope, Long projectId) {
        if (projectId == null) {
            return null;
        }
        if (!dataScopeService.assetsInScope(scope, projectId, null, null)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "project not found");
        }
        return projectId;
    }

    private static String normalizeRange(String raw) {
        if ("7d".equals(raw) || "90d".equals(raw)) {
            return raw;
        }
        return "30d";
    }
}
