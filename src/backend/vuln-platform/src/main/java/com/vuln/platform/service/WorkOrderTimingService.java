package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.util.UserLabels;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.*;

@Service
@RequiredArgsConstructor
public class WorkOrderTimingService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final WorkOrderRepository workOrderRepository;
    private final WorkOrderHandlerLogRepository handlerLogRepository;
    private final WorkOrderItemRepository workOrderItemRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final WorkflowVersionRepository workflowVersionRepository;
    private final SysUserRepository sysUserRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final DataScopeService dataScopeService;
    private final ObjectMapper objectMapper;

    @Transactional(readOnly = true)
    public Map<String, Object> screen(SysUser user, String range) {
        int days = daysOf(range);
        OffsetDateTime now = OffsetDateTime.now(ZONE);
        OffsetDateTime since = now.minusDays(days);
        OffsetDateTime since90 = now.minusDays(90);
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());

        List<WorkOrder> candidates = workOrderRepository.findForTiming(since90);
        Map<Long, Vulnerability> vulns = loadVulns(candidates);
        Map<Long, String> systemNames = names(appSystemRepository, vulns.values().stream().map(Vulnerability::getAppSystemId).toList());
        Map<Long, String> moduleNames = names(appSubsystemRepository, vulns.values().stream().map(Vulnerability::getAppSubsystemId).toList());
        List<WorkOrder> orders = candidates.stream()
                .filter(order -> visible(order, vulns.get(order.getVulnerabilityId()), scope))
                .toList();

        Map<Long, List<WorkOrderHandlerLog>> logs = loadLogs(orders);
        Map<Long, StageBook> books = loadBooks(orders);

        List<Long> discoverToOpen = new ArrayList<>();
        List<Long> openToStart = new ArrayList<>();
        List<Long> startToClose = new ArrayList<>();
        List<Long> discoverToClose = new ArrayList<>();
        int openedIdle = 0;
        int handling = 0;
        int closed = 0;
        Map<String, StageStat> stages = new LinkedHashMap<>();
        List<Slow> slows = new ArrayList<>();
        Map<String, Slice> systems = new LinkedHashMap<>();
        Map<String, Slice> modules = new LinkedHashMap<>();
        Map<String, Slice> priorities = new LinkedHashMap<>();
        Map<String, Slice> assignees = new LinkedHashMap<>();
        Map<Integer, List<Long>> trendStart = new LinkedHashMap<>();
        Map<Integer, List<Long>> trendFinish = new LinkedHashMap<>();
        for (int window : List.of(7, 30, 90)) {
            trendStart.put(window, new ArrayList<>());
            trendFinish.put(window, new ArrayList<>());
        }

        for (WorkOrder order : orders) {
            Vulnerability vuln = vulns.get(order.getVulnerabilityId());
            StageBook book = books.get(order.getWorkflowVersionId());
            String initial = book == null ? "PENDING" : book.initialCode;
            List<WorkOrderHandlerLog> trail = logs.getOrDefault(order.getId(), List.of());
            Path path = walk(order, trail, initial, now);
            OffsetDateTime discovered = discoveredAt(vuln, order.getCreatedAt());
            boolean inWindow = order.getCreatedAt() != null && !order.getCreatedAt().isBefore(since);
            if (inWindow) {
                discoverToOpen.add(minutes(discovered, order.getCreatedAt()));
            }
            if (path.startedAt != null) {
                openToStart.add(minutes(order.getCreatedAt(), path.startedAt));
                if ("CLOSED".equals(order.getStatus()) && order.getClosedAt() != null && !order.getClosedAt().isBefore(since)) {
                    startToClose.add(minutes(path.startedAt, order.getClosedAt()));
                }
            }
            if ("ACTIVE".equals(order.getStatus())) {
                if (path.startedAt == null) {
                    openedIdle++;
                } else {
                    handling++;
                }
            }
            if ("CLOSED".equals(order.getStatus()) && order.getClosedAt() != null && !order.getClosedAt().isBefore(since)) {
                closed++;
                discoverToClose.add(minutes(discovered, order.getClosedAt()));
            }
            Visit current = null;
            for (Visit visit : path.visits) {
                boolean count = visit.open || !visit.end.isBefore(since);
                if (!count) {
                    continue;
                }
                String name = book == null ? visit.code : book.names.getOrDefault(visit.code, visit.code);
                StageStat stat = stages.computeIfAbsent(name, StageStat::new);
                long stay = minutes(visit.start, visit.end);
                stat.samples.add(stay);
                if (visit.open) {
                    current = visit;
                    stat.open++;
                    if (stay >= stat.slowMinutes) {
                        stat.slowMinutes = stay;
                        stat.slowTicket = order.getTicketNo();
                        stat.slowId = order.getId();
                    }
                    slows.add(new Slow(order, name, stay, vuln));
                }
            }
            String system = label(vuln == null ? null : vuln.getAppSystemId(), systemNames, "未挂系统");
            String module = label(vuln == null ? null : vuln.getAppSubsystemId(), moduleNames, "未挂模块");
            String priority = priorityOf(vuln);
            String assignee = order.getAssigneeId() == null ? "未分派" : nameOf(order.getAssigneeId());
            Slice systemSlice = systems.computeIfAbsent(system, Slice::new);
            Slice moduleSlice = modules.computeIfAbsent(system + "\n" + module, key -> new Slice(module));
            moduleSlice.extra = system;
            Slice prioritySlice = priorities.computeIfAbsent(priority, Slice::new);
            Slice assigneeSlice = assignees.computeIfAbsent(assignee, Slice::new);
            if ("ACTIVE".equals(order.getStatus())) {
                systemSlice.open++;
                moduleSlice.open++;
                prioritySlice.open++;
                assigneeSlice.open++;
                if (path.startedAt == null) {
                    systemSlice.idle++;
                    assigneeSlice.idle++;
                }
                if (current != null) {
                    long dwell = minutes(current.start, current.end);
                    String stageName = book == null ? current.code : book.names.getOrDefault(current.code, current.code);
                    systemSlice.dwell.add(dwell);
                    moduleSlice.dwell.add(dwell);
                    prioritySlice.dwell.add(dwell);
                    assigneeSlice.dwell.add(dwell);
                    if (dwell >= assigneeSlice.longest) {
                        assigneeSlice.longest = dwell;
                        assigneeSlice.longestStage = stageName;
                        assigneeSlice.longestId = order.getId();
                        assigneeSlice.longestTicket = order.getTicketNo();
                    }
                }
            }
            if ("CLOSED".equals(order.getStatus()) && order.getClosedAt() != null && !order.getClosedAt().isBefore(since)) {
                long closeMinutes = minutes(discovered, order.getClosedAt());
                systemSlice.closed++;
                systemSlice.close.add(closeMinutes);
                prioritySlice.closed++;
                if (path.startedAt != null) {
                    prioritySlice.finish.add(minutes(path.startedAt, order.getClosedAt()));
                }
            }
            if (path.startedAt != null && !path.startedAt.isBefore(since)) {
                prioritySlice.start.add(minutes(order.getCreatedAt(), path.startedAt));
            }
            for (int window : List.of(7, 30, 90)) {
                OffsetDateTime bound = now.minusDays(window);
                if (path.startedAt != null && !path.startedAt.isBefore(bound)) {
                    trendStart.get(window).add(minutes(order.getCreatedAt(), path.startedAt));
                }
                if (path.startedAt != null && order.getClosedAt() != null && !order.getClosedAt().isBefore(bound)) {
                    trendFinish.get(window).add(minutes(path.startedAt, order.getClosedAt()));
                }
            }
        }

        Waiting waiting = waiting(scope, now);
        slows.sort(Comparator.comparingLong((Slow slow) -> slow.minutes).reversed());
        List<Map<String, Object>> slowRows = new ArrayList<>();
        for (Slow slow : slows.stream().limit(8).toList()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("workOrderId", slow.order.getId());
            row.put("ticketNo", slow.order.getTicketNo());
            row.put("title", slow.order.getTitle());
            row.put("stageName", slow.stage);
            row.put("hours", hours(slow.minutes));
            row.put("assigneeName", nameOf(slow.order.getAssigneeId()));
            row.put("systemName", systemName(slow.vuln));
            slowRows.add(row);
        }

        List<Map<String, Object>> stageRows = new ArrayList<>();
        for (StageStat stat : stages.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", stat.name);
            row.put("openCount", stat.open);
            row.put("medianHours", hours(median(stat.samples)));
            row.put("avgHours", hours(average(stat.samples)));
            row.put("slowTicketNo", stat.slowTicket);
            row.put("slowWorkOrderId", stat.slowId);
            row.put("slowHours", stat.slowId == null ? null : hours(stat.slowMinutes));
            stageRows.add(row);
        }
        stageRows.sort(Comparator.comparingDouble((Map<String, Object> row) -> {
            Object value = row.get("medianHours");
            return value == null ? -1 : ((Number) value).doubleValue();
        }).reversed());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rangeDays", days);
        out.put("generatedAt", now);
        out.put("notOpened", waiting.count);
        out.put("notOpenedMedianHours", hours(median(waiting.minutes)));
        out.put("openedIdle", openedIdle);
        out.put("handling", handling);
        out.put("closed", closed);
        out.put("discoverToOpenMedianHours", hours(median(discoverToOpen)));
        out.put("openToStartMedianHours", hours(median(openToStart)));
        out.put("startToCloseMedianHours", hours(median(startToClose)));
        out.put("discoverToCloseMedianHours", hours(median(discoverToClose)));
        out.put("stages", stageRows);
        out.put("slowTickets", slowRows);
        out.put("systems", systemRows(systems));
        out.put("modules", moduleRows(modules));
        out.put("priorities", priorityRows(priorities));
        out.put("assignees", assigneeRows(assignees));
        out.put("trends", trendRows(trendStart, trendFinish));
        return out;
    }

    private List<Map<String, Object>> systemRows(Map<String, Slice> slices) {
        return slices.values().stream()
                .sorted(Comparator.comparingDouble((Slice slice) -> value(median(slice.close))).reversed()
                        .thenComparingInt(slice -> slice.open).reversed())
                .limit(12)
                .map(slice -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("name", slice.name);
                    row.put("openCount", slice.open);
                    row.put("idleCount", slice.idle);
                    row.put("closed", slice.closed);
                    row.put("discoverToCloseMedianHours", hours(median(slice.close)));
                    row.put("currentDwellMedianHours", hours(median(slice.dwell)));
                    return row;
                })
                .toList();
    }

    private List<Map<String, Object>> moduleRows(Map<String, Slice> slices) {
        return slices.values().stream()
                .filter(slice -> slice.open > 0)
                .sorted(Comparator.comparingDouble((Slice slice) -> value(median(slice.dwell))).reversed())
                .limit(12)
                .map(slice -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("name", slice.name);
                    row.put("systemName", slice.extra);
                    row.put("openCount", slice.open);
                    row.put("currentDwellMedianHours", hours(median(slice.dwell)));
                    return row;
                })
                .toList();
    }

    private List<Map<String, Object>> priorityRows(Map<String, Slice> slices) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (String level : List.of("P0", "P1", "P2", "P3", "未计算")) {
            Slice slice = slices.get(level);
            if (slice == null) {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", level);
            row.put("openCount", slice.open);
            row.put("closed", slice.closed);
            row.put("openToStartMedianHours", hours(median(slice.start)));
            row.put("startToCloseMedianHours", hours(median(slice.finish)));
            row.put("currentDwellMedianHours", hours(median(slice.dwell)));
            rows.add(row);
        }
        return rows;
    }

    private List<Map<String, Object>> assigneeRows(Map<String, Slice> slices) {
        return slices.values().stream()
                .filter(slice -> slice.open > 0)
                .sorted(Comparator.comparingInt((Slice slice) -> slice.open).reversed()
                        .thenComparingLong(slice -> slice.longest).reversed())
                .limit(12)
                .map(slice -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("name", slice.name);
                    row.put("openCount", slice.open);
                    row.put("idleCount", slice.idle);
                    row.put("longestHours", slice.longest < 0 ? null : hours(slice.longest));
                    row.put("longestStage", slice.longestStage);
                    row.put("workOrderId", slice.longestId);
                    row.put("ticketNo", slice.longestTicket);
                    return row;
                })
                .toList();
    }

    private List<Map<String, Object>> trendRows(Map<Integer, List<Long>> start, Map<Integer, List<Long>> finish) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int window : List.of(7, 30, 90)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", "近 " + window + " 天");
            row.put("openToStartMedianHours", hours(median(start.get(window))));
            row.put("startToCloseMedianHours", hours(median(finish.get(window))));
            rows.add(row);
        }
        return rows;
    }

    private static double value(Long minutes) {
        return minutes == null ? -1 : minutes;
    }

    private <T> Map<Long, String> names(org.springframework.data.jpa.repository.JpaRepository<T, Long> repository,
                                        List<Long> ids) {
        Set<Long> present = new HashSet<>();
        for (Long id : ids) {
            if (id != null) {
                present.add(id);
            }
        }
        Map<Long, String> out = new HashMap<>();
        if (present.isEmpty()) {
            return out;
        }
        for (T entity : repository.findAllById(present)) {
            if (entity instanceof AppSystem system) {
                out.put(system.getId(), system.getName());
            } else if (entity instanceof AppSubsystem subsystem) {
                out.put(subsystem.getId(), subsystem.getName());
            }
        }
        return out;
    }

    private static String label(Long id, Map<Long, String> names, String missing) {
        if (id == null) {
            return missing;
        }
        String name = names.get(id);
        return name == null || name.isBlank() ? missing : name;
    }

    private static String priorityOf(Vulnerability vuln) {
        if (vuln == null || vuln.getVptLevel() == null || vuln.getVptLevel().isBlank()) {
            return "未计算";
        }
        String level = vuln.getVptLevel().trim().toUpperCase(Locale.ROOT);
        return switch (level) {
            case "P0", "P1", "P2", "P3" -> level;
            default -> "未计算";
        };
    }

    private boolean visible(WorkOrder order, Vulnerability vuln, DataScopeService.EffectiveScope scope) {
        if (scope.all()) {
            return true;
        }
        if (vuln == null) {
            return false;
        }
        return dataScopeService.isVisible(vuln, scope);
    }

    private Map<Long, Vulnerability> loadVulns(List<WorkOrder> orders) {
        Set<Long> ids = new HashSet<>();
        for (WorkOrder order : orders) {
            if (order.getVulnerabilityId() != null) {
                ids.add(order.getVulnerabilityId());
            }
        }
        Map<Long, Vulnerability> out = new HashMap<>();
        if (!ids.isEmpty()) {
            for (Vulnerability vuln : vulnerabilityRepository.findAllById(ids)) {
                out.put(vuln.getId(), vuln);
            }
        }
        return out;
    }

    private Map<Long, List<WorkOrderHandlerLog>> loadLogs(List<WorkOrder> orders) {
        List<Long> ids = orders.stream().map(WorkOrder::getId).toList();
        Map<Long, List<WorkOrderHandlerLog>> out = new HashMap<>();
        for (int from = 0; from < ids.size(); from += 500) {
            List<Long> slice = ids.subList(from, Math.min(from + 500, ids.size()));
            for (WorkOrderHandlerLog log : handlerLogRepository.findByWorkOrderIdInOrderByWorkOrderIdAscCreatedAtAscIdAsc(slice)) {
                out.computeIfAbsent(log.getWorkOrderId(), key -> new ArrayList<>()).add(log);
            }
        }
        return out;
    }

    private Waiting waiting(DataScopeService.EffectiveScope scope, OffsetDateTime now) {
        Set<Long> linked = new HashSet<>(workOrderRepository.findDistinctVulnerabilityIds());
        linked.addAll(workOrderItemRepository.findDistinctVulnerabilityIds());
        List<Long> minutes = new ArrayList<>();
        int count = 0;
        for (Object[] row : vulnerabilityRepository.findTimingWaiting()) {
            Long id = (Long) row[0];
            if (linked.contains(id) || !visibleRow(row, scope)) {
                continue;
            }
            OffsetDateTime discovered = row[1] instanceof OffsetDateTime found ? found
                    : row[2] instanceof OffsetDateTime created ? created : now;
            count++;
            minutes.add(minutes(discovered, now));
        }
        return new Waiting(count, minutes);
    }

    private boolean visibleRow(Object[] row, DataScopeService.EffectiveScope scope) {
        Vulnerability probe = new Vulnerability();
        probe.setId((Long) row[0]);
        probe.setProjectAssetId((Long) row[3]);
        probe.setAppSystemId((Long) row[4]);
        probe.setAppSubsystemId((Long) row[5]);
        probe.setOrgUnitId((Long) row[6]);
        probe.setSourceTypeId((Long) row[7]);
        return dataScopeService.isVisible(probe, scope);
    }

    private Map<Long, StageBook> loadBooks(List<WorkOrder> orders) {
        Set<Long> ids = new HashSet<>();
        for (WorkOrder order : orders) {
            if (order.getWorkflowVersionId() != null) {
                ids.add(order.getWorkflowVersionId());
            }
        }
        Map<Long, StageBook> out = new HashMap<>();
        if (ids.isEmpty()) {
            return out;
        }
        for (WorkflowVersion version : workflowVersionRepository.findAllById(ids)) {
            out.put(version.getId(), readBook(version.getSnapshotJson()));
        }
        return out;
    }

    private StageBook readBook(String json) {
        StageBook book = new StageBook();
        if (json == null || json.isBlank()) {
            return book;
        }
        try {
            JsonNode stages = objectMapper.readTree(json).path("stages");
            if (!stages.isArray()) {
                return book;
            }
            for (JsonNode stage : stages) {
                String code = stage.path("code").asText("");
                String name = stage.path("name").asText(code);
                if (!code.isBlank()) {
                    book.names.put(code, name.isBlank() ? code : name);
                }
                if ("INITIAL".equalsIgnoreCase(stage.path("type").asText(""))) {
                    book.initialCode = code.isBlank() ? "PENDING" : code;
                }
            }
        } catch (Exception ignored) {
            return book;
        }
        return book;
    }

    private Path walk(WorkOrder order, List<WorkOrderHandlerLog> logs, String initial, OffsetDateTime now) {
        String stage = initial;
        OffsetDateTime start = order.getCreatedAt() == null ? now : order.getCreatedAt();
        OffsetDateTime startedAt = null;
        List<Visit> visits = new ArrayList<>();
        for (WorkOrderHandlerLog log : logs) {
            if (!"TRANSITION".equals(log.getEventType()) || log.getToStage() == null || log.getToStage().isBlank()) {
                continue;
            }
            if (log.getToStage().equals(stage)) {
                continue;
            }
            OffsetDateTime at = log.getCreatedAt() == null ? now : log.getCreatedAt();
            if (startedAt == null && !log.getToStage().equals(initial)) {
                startedAt = at;
            }
            visits.add(new Visit(stage, start, at, false));
            stage = log.getToStage();
            start = at;
        }
        OffsetDateTime end = "CLOSED".equals(order.getStatus()) && order.getClosedAt() != null ? order.getClosedAt() : now;
        visits.add(new Visit(stage, start, end, "ACTIVE".equals(order.getStatus())));
        return new Path(startedAt, visits);
    }

    private String systemName(Vulnerability vuln) {
        if (vuln == null || vuln.getAppSystemId() == null) {
            return "";
        }
        return appSystemRepository.findById(vuln.getAppSystemId()).map(AppSystem::getName).orElse("");
    }

    private static OffsetDateTime discoveredAt(Vulnerability vuln, OffsetDateTime fallback) {
        if (vuln != null && vuln.getDiscoveredAt() != null) {
            return vuln.getDiscoveredAt();
        }
        if (vuln != null && vuln.getCreatedAt() != null) {
            return vuln.getCreatedAt();
        }
        return fallback;
    }

    private String nameOf(Long userId) {
        if (userId == null) {
            return "";
        }
        return sysUserRepository.findById(userId).map(UserLabels::format).orElse("");
    }

    private static String text(Long id) {
        return id == null ? "" : String.valueOf(id);
    }

    private static long minutes(OffsetDateTime from, OffsetDateTime to) {
        if (from == null || to == null || to.isBefore(from)) {
            return 0;
        }
        return Math.max(0, Duration.between(from, to).toMinutes());
    }

    private static Long median(List<Long> values) {
        if (values.isEmpty()) {
            return null;
        }
        List<Long> sorted = new ArrayList<>(values);
        sorted.sort(Long::compareTo);
        int mid = sorted.size() / 2;
        if (sorted.size() % 2 == 1) {
            return sorted.get(mid);
        }
        return (sorted.get(mid - 1) + sorted.get(mid)) / 2;
    }

    private static Long average(List<Long> values) {
        if (values.isEmpty()) {
            return null;
        }
        long sum = 0;
        for (Long value : values) {
            sum += value;
        }
        return sum / values.size();
    }

    private static Double hours(Long minutes) {
        if (minutes == null) {
            return null;
        }
        return Math.round(minutes / 6.0) / 10.0;
    }

    private static int daysOf(String range) {
        if ("7d".equals(range)) {
            return 7;
        }
        if ("90d".equals(range)) {
            return 90;
        }
        return 30;
    }

    private record Visit(String code, OffsetDateTime start, OffsetDateTime end, boolean open) {
    }

    private record Path(OffsetDateTime startedAt, List<Visit> visits) {
    }

    private record Waiting(int count, List<Long> minutes) {
    }

    private record Slow(WorkOrder order, String stage, long minutes, Vulnerability vuln) {
    }

    private static final class StageBook {
        private String initialCode = "PENDING";
        private final Map<String, String> names = new HashMap<>();
    }

    private static final class Slice {
        private final String name;
        private String extra = "";
        private int open;
        private int idle;
        private int closed;
        private final List<Long> close = new ArrayList<>();
        private final List<Long> start = new ArrayList<>();
        private final List<Long> finish = new ArrayList<>();
        private final List<Long> dwell = new ArrayList<>();
        private long longest = -1;
        private String longestStage = "";
        private Long longestId;
        private String longestTicket = "";

        private Slice(String name) {
            this.name = name;
        }
    }

    private static final class StageStat {
        private final String name;
        private final List<Long> samples = new ArrayList<>();
        private int open;
        private long slowMinutes = -1;
        private String slowTicket;
        private Long slowId;

        private StageStat(String name) {
            this.name = name;
        }
    }
}
