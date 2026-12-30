package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.math.BigDecimal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.GZIPInputStream;

@Slf4j
@Service
@RequiredArgsConstructor
public class VptService {

    private static final int PAGE = 200;
    private static final String EPSS_URL = "https://api.first.org/data/v1/epss?cve=";

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ScanFindingRepository scanFindingRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ScanTaskRepository scanTaskRepository;
    private final KevCveRepository kevCveRepository;
    private final VptRunRepository vptRunRepository;
    private final PlatformTransactionManager transactionManager;
    private final ObjectMapper objectMapper;
    private final VptModelService vptModelService;
    private ExecutorService calcExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "vpt-calc");
        thread.setDaemon(true);
        return thread;
    });

    public Map<String, Object> submit(String scope, Long scopeId) {
        String normalized = normalizeScope(scope);
        Long id = resolveScopeId(normalized, scopeId);
        VptRun running = vptRunRepository.findFirstByStatusOrderByIdDesc("RUNNING").orElse(null);
        if (running != null) {
            OffsetDateTime started = running.getStartedAt() == null ? running.getCreatedAt() : running.getStartedAt();
            if (started != null && started.isBefore(OffsetDateTime.now().minusHours(2))) {
                running.setStatus("FAILED");
                running.setFinishedAt(OffsetDateTime.now());
                running.setMessage("计算超过两小时未结束，已释放");
                vptRunRepository.save(running);
            } else {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "已有优先级计算在进行，请稍后再试");
            }
        }
        VptRun run = new VptRun();
        run.setScope(normalized);
        run.setScopeId(id);
        run.setStatus("QUEUED");
        run.setProcessedCount(0);
        run.setCreatedAt(OffsetDateTime.now());
        run = vptRunRepository.save(run);
        Long runId = run.getId();
        calcExecutor.submit(() -> execute(runId));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("runId", runId);
        body.put("status", "QUEUED");
        body.put("scope", normalized);
        body.put("scopeId", id);
        return body;
    }

    public void submitQuietly(String scope, Long scopeId) {
        Runnable task = () -> {
            try {
                submit(scope, scopeId);
            } catch (ResponseStatusException ex) {
                if (ex.getStatusCode().value() == 409) {
                    log.info("VPT recalculation skipped because another run is active: {} {}", scope, scopeId);
                } else {
                    log.warn("VPT recalculation not submitted: {}", ex.getReason());
                }
            }
        };
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    task.run();
                }
            });
            return;
        }
        task.run();
    }

    /** 定时任务：按配置的网址刷新；没填 EPSS 网址时改查 FIRST 接口。失败则沿用已有数据。 */
    public void refreshFeedsBestEffort() {
        VptModel model = vptModelService.current();
        String kevUrl = model.getKevUrl();
        if (kevUrl != null && !kevUrl.isBlank()) {
            try {
                importKevFromUrl(kevUrl);
            } catch (Exception e) {
                log.warn("KEV download skipped, keep uploaded catalog: {}", e.getMessage());
            }
        }
        String epssUrl = model.getEpssUrl();
        try {
            if (epssUrl != null && !epssUrl.isBlank()) {
                importEpssFromUrl(epssUrl);
            } else {
                refreshEpssFromApi();
            }
        } catch (Exception e) {
            log.warn("EPSS download skipped, keep uploaded scores: {}", e.getMessage());
        }
    }

    public int importEpssFromUrl(String url) {
        String normalized = requireFeedUrl(url, "EPSS 网址");
        vptModelService.noteFeedUrl("epss", normalized);
        return importEpss(download(normalized), fileName(normalized));
    }

    public int importKevFromUrl(String url) {
        String normalized = requireFeedUrl(url, "在野利用网址");
        vptModelService.noteFeedUrl("kev", normalized);
        return importKev(download(normalized), fileName(normalized));
    }

    public int importKev(byte[] content, String filename) {
        String text = unpack(content, filename);
        List<KevCve> rows = text.trim().startsWith("{") || text.trim().startsWith("[")
                ? parseKevJson(text)
                : parseKevCsv(text);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "在野利用清单里没有 CVE");
        }
        Map<String, KevCve> unique = new LinkedHashMap<>();
        for (KevCve row : rows) {
            unique.put(row.getCveId(), row);
        }
        List<KevCve> stored = new ArrayList<>(unique.values());
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        Integer saved = tx.execute(status -> {
            kevCveRepository.deleteAllInBatch();
            kevCveRepository.saveAll(stored);
            return stored.size();
        });
        int count = saved == null ? stored.size() : saved;
        vptModelService.noteKev(filename, count);
        return count;
    }

    public int importEpss(byte[] content, String filename) {
        String text = unpack(content, filename);
        Map<String, BigDecimal> scores = parseEpss(text);
        if (scores.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "EPSS 文件里没有 CVE 分数");
        }
        Set<String> known = new HashSet<>(vulnerabilityRepository.findDistinctOpenCveIds());
        List<String> targets = new ArrayList<>();
        for (String cve : known) {
            if (scores.containsKey(normalizeCve(cve))) {
                targets.add(cve);
            }
        }
        if (targets.isEmpty()) {
            vptModelService.noteEpss(filename, 0);
            return 0;
        }
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        int[] updated = {0};
        tx.executeWithoutResult(status -> {
            List<Vulnerability> matched = vulnerabilityRepository.findByDeletedAtIsNullAndCveIdIn(targets);
            for (Vulnerability vuln : matched) {
                BigDecimal score = scores.get(normalizeCve(vuln.getCveId()));
                if (score == null) {
                    continue;
                }
                vuln.setEpssScore(score);
                updated[0]++;
            }
            vulnerabilityRepository.saveAll(matched);
        });
        vptModelService.noteEpss(filename, updated[0]);
        return updated[0];
    }

    private void execute(Long runId) {
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        VptRun run = tx.execute(status -> vptRunRepository.findById(runId).orElse(null));
        if (run == null) {
            return;
        }
        tx.executeWithoutResult(status -> {
            VptRun current = vptRunRepository.findById(runId).orElseThrow();
            current.setStatus("RUNNING");
            current.setStartedAt(OffsetDateTime.now());
        });
        try {
            List<Long> ids = loadIds(run.getScope(), run.getScopeId());
            Map<Long, AppSystem> systems = new HashMap<>();
            appSystemRepository.findAll().forEach(s -> systems.put(s.getId(), s));
            Map<Long, AppSubsystem> subsystems = new HashMap<>();
            appSubsystemRepository.findAll().forEach(s -> subsystems.put(s.getId(), s));
            Set<String> kev = new HashSet<>(kevCveRepository.findAll().stream().map(KevCve::getCveId).toList());
            VptModel model = vptModelService.current();
            int done = 0;
            for (Long id : ids) {
                scoreOne(id, systems, subsystems, kev, model);
                done++;
            }
            int processed = done;
            tx.executeWithoutResult(status -> {
                VptRun current = vptRunRepository.findById(runId).orElseThrow();
                current.setStatus("COMPLETED");
                current.setProcessedCount(processed);
                current.setFinishedAt(OffsetDateTime.now());
                current.setMessage("已计算 " + processed + " 条");
            });
        } catch (Exception e) {
            log.error("VPT run {} failed", runId, e);
            tx.executeWithoutResult(status -> {
                VptRun current = vptRunRepository.findById(runId).orElse(null);
                if (current == null) {
                    return;
                }
                current.setStatus("FAILED");
                current.setFinishedAt(OffsetDateTime.now());
                current.setMessage(e.getMessage() == null ? "计算失败" : e.getMessage());
            });
        }
    }

    private void scoreOne(Long id, Map<Long, AppSystem> systems, Map<Long, AppSubsystem> subsystems, Set<String> kev, VptModel model) {
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        tx.executeWithoutResult(status -> {
            Vulnerability vuln = vulnerabilityRepository.findById(id).orElse(null);
            if (vuln == null || vuln.getDeletedAt() != null) {
                return;
            }
            AppSubsystem subsystem = vuln.getAppSubsystemId() == null ? null : subsystems.get(vuln.getAppSubsystemId());
            AppSystem system = vuln.getAppSystemId() == null ? null : systems.get(vuln.getAppSystemId());
            if (system == null && subsystem != null) {
                system = systems.get(subsystem.getAppSystemId());
            }
            Boolean exposed = exposure(subsystem, system);
            String cert = system == null ? null : system.getCertLevel();
            boolean knownExploited = vuln.getCveId() != null && kev.contains(normalizeCve(vuln.getCveId()));
            Score score = score(vuln, exposed, cert, knownExploited, model);
            String previousLevel = vuln.getVptLevel();
            OffsetDateTime previousCalculatedAt = vuln.getVptCalculatedAt();
            vuln.setVptScore(score.total);
            vuln.setVptLevel(score.level);
            vuln.setVptFactors(score.factors);
            applySla(vuln, previousLevel, previousCalculatedAt, score.level, model);
            vuln.setVptCalculatedAt(OffsetDateTime.now());
        });
    }

    private static void applySla(Vulnerability vuln, String previousLevel, OffsetDateTime previousCalculatedAt,
                                 String level, VptModel model) {
        if (!isPriorityLevel(level)) {
            vuln.setSlaDueAt(null);
            return;
        }
        if (vuln.getVptRatedAt() == null) {
            boolean alreadyRated = isPriorityLevel(previousLevel) && previousCalculatedAt != null;
            vuln.setVptRatedAt(alreadyRated ? previousCalculatedAt : OffsetDateTime.now());
        }
        LocalDate ratedOn = vuln.getVptRatedAt().atZoneSameInstant(ZoneId.of("Asia/Shanghai")).toLocalDate();
        vuln.setSlaDueAt(ratedOn.plusDays(slaDays(level, model)));
    }

    private static boolean isPriorityLevel(String level) {
        return "P0".equals(level) || "P1".equals(level) || "P2".equals(level) || "P3".equals(level);
    }

    private static int slaDays(String level, VptModel model) {
        return switch (level) {
            case "P0" -> model.getSlaP0Days();
            case "P1" -> model.getSlaP1Days();
            case "P2" -> model.getSlaP2Days();
            default -> model.getSlaP3Days();
        };
    }

    private static Boolean exposure(AppSubsystem subsystem, AppSystem system) {
        if (subsystem != null && subsystem.getInternetFacing() != null) {
            return subsystem.getInternetFacing();
        }
        return system == null ? null : system.getInternetFacing();
    }

    private Score score(Vulnerability vuln, Boolean exposed, String cert, boolean kev, VptModel model) {
        List<Map<String, Object>> factors = new ArrayList<>();
        int severityPoints = severityPoints(vuln, factors, model);
        int exposurePoints = Boolean.TRUE.equals(exposed) ? model.getExposurePublic() : model.getExposureInternal();
        factors.add(factor("exposure", "暴露面", Boolean.TRUE.equals(exposed) ? "外网" : "内网或未标", exposurePoints));
        int assetPoints = assetPoints(cert, model);
        factors.add(factor("asset", "等保级别", cert == null || cert.isBlank() ? "未定级" : cert, assetPoints));
        int regulatoryPoints = vuln.isRegulatory() ? model.getRegulatoryHit() : 0;
        factors.add(factor("regulatory", "监管", vuln.isRegulatory() ? "已命中" : "未命中", regulatoryPoints));
        int epssPoints = 0;
        if (vuln.getEpssScore() != null) {
            epssPoints = vuln.getEpssScore().multiply(BigDecimal.valueOf(model.getEpssMultiplier()))
                    .setScale(0, java.math.RoundingMode.HALF_UP).intValue();
            epssPoints = Math.max(0, Math.min(model.getEpssCap(), epssPoints));
        }
        factors.add(factor("epss", "30天利用概率", vuln.getEpssScore() == null ? "无 EPSS" : vuln.getEpssScore().toPlainString(), epssPoints));
        int whitelistPoints = whitelistPoints(vuln, factors, model);
        int total = Math.min(model.getScoreCap(), severityPoints + exposurePoints + assetPoints + regulatoryPoints + epssPoints + whitelistPoints);
        String level = levelOf(total, model);
        if (kev && Boolean.TRUE.equals(exposed)) {
            factors.add(factor("kev", "在野利用", "清单命中且模块或系统为外网，定为 P0", 0));
            level = "P0";
            total = Math.max(total, model.getKevExposedFloorScore());
        } else if (kev) {
            factors.add(factor("kev", "在野利用", "清单命中，等级不低于 P1", 0));
            if ("P2".equals(level) || "P3".equals(level)) {
                level = "P1";
            }
            total = Math.max(total, model.getKevFloorScore());
        } else {
            factors.add(factor("kev", "在野利用", "未命中", 0));
        }
        total = Math.min(model.getScoreCap(), total);
        return new Score(total, level, factors);
    }

    private static int severityPoints(Vulnerability vuln, List<Map<String, Object>> factors, VptModel model) {
        int points;
        String input;
        if (vuln.getCvssScore() != null) {
            points = vuln.getCvssScore().multiply(BigDecimal.valueOf(model.getCvssMultiplier()))
                    .setScale(0, java.math.RoundingMode.HALF_UP).intValue();
            points = Math.max(0, Math.min(model.getCvssCap(), points));
            input = "CVSS " + vuln.getCvssScore().toPlainString();
        } else {
            points = switch (vuln.getSeverityLevel() == null ? "" : vuln.getSeverityLevel().toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> model.getSeverityCritical();
                case "HIGH" -> model.getSeverityHigh();
                case "MEDIUM" -> model.getSeverityMedium();
                case "LOW" -> model.getSeverityLow();
                default -> 0;
            };
            input = "严重级别 " + (vuln.getSeverityLevel() == null ? "无" : vuln.getSeverityLevel());
        }
        factors.add(factor("cvss", "漏洞本身", input, points));
        return points;
    }

    private static int assetPoints(String cert, VptModel model) {
        if (cert == null) {
            return model.getCertOther();
        }
        return switch (cert.trim()) {
            case "四级" -> model.getCertLevel4();
            case "三级" -> model.getCertLevel3();
            case "二级" -> model.getCertLevel2();
            case "一级" -> model.getCertLevel1();
            default -> model.getCertOther();
        };
    }

    private static String levelOf(int score, VptModel model) {
        if (score >= model.getLevelP0()) return "P0";
        if (score >= model.getLevelP1()) return "P1";
        if (score >= model.getLevelP2()) return "P2";
        return "P3";
    }

    private static int whitelistPoints(Vulnerability vuln, List<Map<String, Object>> factors, VptModel model) {
        if (!vuln.isWhitelisted() || vuln.getWhitelistExpiresAt() == null
                || model.getWhitelistSoonDays() <= 0 || model.getWhitelistSoonPoints() <= 0) {
            return 0;
        }
        LocalDate today = LocalDate.now(ZoneId.of("Asia/Shanghai"));
        LocalDate expires = vuln.getWhitelistExpiresAt().atZoneSameInstant(ZoneId.of("Asia/Shanghai")).toLocalDate();
        long days = ChronoUnit.DAYS.between(today, expires);
        if (days < 0 || days > model.getWhitelistSoonDays()) {
            return 0;
        }
        String input = days == 0 ? "白名单今天到期" : "白名单剩余 " + days + " 天";
        factors.add(factor("whitelist", "白名单", input, model.getWhitelistSoonPoints()));
        return model.getWhitelistSoonPoints();
    }

    private static Map<String, Object> factor(String code, String label, String input, int points) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("code", code);
        row.put("label", label);
        row.put("input", input);
        row.put("points", points);
        return row;
    }

    private List<Long> loadIds(String scope, Long scopeId) {
        return switch (scope) {
            case "SYSTEM" -> vulnerabilityRepository.findByDeletedAtIsNullAndAppSystemId(scopeId).stream().map(Vulnerability::getId).toList();
            case "SUBSYSTEM" -> vulnerabilityRepository.findByDeletedAtIsNullAndAppSubsystemId(scopeId).stream().map(Vulnerability::getId).toList();
            case "TASK" -> scanFindingRepository.findByScanTaskId(scopeId).stream()
                    .map(ScanFinding::getVulnerabilityId).filter(java.util.Objects::nonNull).distinct().toList();
            case "VULN" -> List.of(scopeId);
            case "ALL" -> allIds();
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知计算范围");
        };
    }

    private List<Long> allIds() {
        List<Long> ids = new ArrayList<>();
        int page = 0;
        while (true) {
            var slice = vulnerabilityRepository.findAll(PageRequest.of(page, PAGE));
            if (slice.isEmpty()) {
                break;
            }
            slice.getContent().stream().filter(v -> v.getDeletedAt() == null).map(Vulnerability::getId).forEach(ids::add);
            if (!slice.hasNext()) {
                break;
            }
            page++;
        }
        return ids;
    }

    private Long resolveScopeId(String scope, Long scopeId) {
        if ("ALL".equals(scope)) {
            return null;
        }
        if (scopeId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请指定计算对象");
        }
        return switch (scope) {
            case "SYSTEM" -> appSystemRepository.findById(scopeId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "应用系统不存在")).getId();
            case "SUBSYSTEM" -> appSubsystemRepository.findById(scopeId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "系统模块不存在")).getId();
            case "TASK" -> scanTaskRepository.findById(scopeId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "扫描任务不存在")).getId();
            case "VULN" -> vulnerabilityRepository.findById(scopeId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "漏洞不存在")).getId();
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知计算范围");
        };
    }

    public Long resolveCode(String scope, String code) {
        if (code == null || code.isBlank()) {
            return null;
        }
        String trimmed = code.trim();
        return switch (normalizeScope(scope)) {
            case "SYSTEM" -> appSystemRepository.findByCode(trimmed).map(AppSystem::getId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "应用系统不存在"));
            case "TASK" -> scanTaskRepository.findByTaskNo(trimmed).map(ScanTask::getId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "扫描任务不存在"));
            case "VULN" -> vulnerabilityRepository.findByVulnNo(trimmed).map(Vulnerability::getId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "漏洞不存在"));
            default -> null;
        };
    }

    private void refreshEpssFromApi() {
        List<String> cves = vulnerabilityRepository.findDistinctOpenCveIds();
        if (cves.isEmpty()) {
            return;
        }
        Map<String, BigDecimal> scores = new HashMap<>();
        for (int i = 0; i < cves.size(); i += 80) {
            List<String> batch = cves.subList(i, Math.min(cves.size(), i + 80));
            String body = RestClient.create().get().uri(EPSS_URL + String.join(",", batch)).retrieve().body(String.class);
            if (body == null) {
                continue;
            }
            try {
                JsonNode data = objectMapper.readTree(body).path("data");
                if (data.isArray()) {
                    for (JsonNode row : data) {
                        String cve = normalizeCve(row.path("cve").asText(null));
                        if (cve != null && row.hasNonNull("epss")) {
                            scores.put(cve, new BigDecimal(row.get("epss").asText()));
                        }
                    }
                }
            } catch (Exception e) {
                throw new IllegalStateException("EPSS 响应无法解析", e);
            }
        }
        applyEpss(scores);
    }

    private void applyEpss(Map<String, BigDecimal> scores) {
        if (scores.isEmpty()) {
            return;
        }
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        tx.executeWithoutResult(status -> {
            List<Vulnerability> rows = vulnerabilityRepository.findByDeletedAtIsNullAndCveIdIn(new ArrayList<>(scores.keySet()));
            for (Vulnerability vuln : rows) {
                BigDecimal score = scores.get(normalizeCve(vuln.getCveId()));
                if (score != null) {
                    vuln.setEpssScore(score);
                }
            }
            vulnerabilityRepository.saveAll(rows);
        });
    }

    private List<KevCve> parseKevJson(String text) {
        try {
            JsonNode root = objectMapper.readTree(text);
            JsonNode list = root.isArray() ? root : root.path("vulnerabilities");
            List<KevCve> rows = new ArrayList<>();
            OffsetDateTime now = OffsetDateTime.now();
            if (!list.isArray()) {
                return rows;
            }
            for (JsonNode item : list) {
                String cve = normalizeCve(item.path("cveID").asText(item.path("cveId").asText(item.path("cve").asText(null))));
                if (cve == null) {
                    continue;
                }
                KevCve row = new KevCve();
                row.setCveId(cve);
                row.setVulnName(trimToNull(item.path("vulnerabilityName").asText(null)));
                String added = item.path("dateAdded").asText(null);
                if (added != null && !added.isBlank()) {
                    row.setDateAdded(LocalDate.parse(added.substring(0, Math.min(10, added.length()))));
                }
                row.setSyncedAt(now);
                rows.add(row);
            }
            return rows;
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "在野利用清单不是合法 JSON");
        }
    }

    private List<KevCve> parseKevCsv(String text) {
        List<KevCve> rows = new ArrayList<>();
        OffsetDateTime now = OffsetDateTime.now();
        for (String line : text.split("\\R")) {
            String cell = line.split(",")[0].trim().replace("\"", "");
            if (cell.isEmpty() || cell.equalsIgnoreCase("cve") || cell.equalsIgnoreCase("cve_id") || cell.equalsIgnoreCase("cveID")) {
                continue;
            }
            String cve = normalizeCve(cell);
            if (cve == null) {
                continue;
            }
            KevCve row = new KevCve();
            row.setCveId(cve);
            row.setSyncedAt(now);
            rows.add(row);
        }
        return rows;
    }

    private Map<String, BigDecimal> parseEpss(String text) {
        Map<String, BigDecimal> scores = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] cells = line.split(",");
                if (cells.length < 2) {
                    continue;
                }
                String cve = normalizeCve(cells[0].replace("\"", "").trim());
                if (cve == null || "cve".equalsIgnoreCase(cells[0].trim())) {
                    continue;
                }
                try {
                    scores.put(cve, new BigDecimal(cells[1].trim()));
                } catch (NumberFormatException ignored) {
                    // 跳过表头或坏行
                }
            }
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "EPSS 文件无法解析");
        }
        return scores;
    }

    private byte[] download(String url) {
        try {
            SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(Duration.ofSeconds(15));
            factory.setReadTimeout(Duration.ofSeconds(90));
            byte[] body = RestClient.builder().requestFactory(factory).build()
                    .get().uri(url).retrieve().body(byte[].class);
            if (body == null || body.length == 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "网址没有返回内容");
            }
            if (body.length > 80 * 1024 * 1024) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "文件超过 80MB");
            }
            return body;
        } catch (ResponseStatusException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无法从该网址下载");
        }
    }

    private static String requireFeedUrl(String url, String label) {
        if (url == null || url.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写" + label);
        }
        String trimmed = url.trim();
        if (trimmed.length() > 512 || !(trimmed.startsWith("http://") || trimmed.startsWith("https://"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + " 须是 http 或 https 地址");
        }
        return trimmed;
    }

    private static String fileName(String url) {
        try {
            String path = URI.create(url).getPath();
            if (path == null || path.isBlank() || path.endsWith("/")) {
                return "feed";
            }
            String name = path.substring(path.lastIndexOf('/') + 1);
            return name.isBlank() ? "feed" : name;
        } catch (Exception ex) {
            return "feed";
        }
    }

    private static String unpack(byte[] content, String filename) {
        boolean gzip = (filename != null && filename.toLowerCase(Locale.ROOT).endsWith(".gz"))
                || (content.length > 2 && content[0] == 0x1f && content[1] == (byte) 0x8b);
        try {
            if (!gzip) {
                return new String(content, StandardCharsets.UTF_8);
            }
            try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(content))) {
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "文件无法解压");
        }
    }

    private static String normalizeScope(String scope) {
        if (scope == null || scope.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择计算范围");
        }
        return scope.trim().toUpperCase(Locale.ROOT);
    }

    private static String normalizeCve(String cve) {
        if (cve == null) {
            return null;
        }
        String trimmed = cve.trim().toUpperCase(Locale.ROOT);
        return trimmed.startsWith("CVE-") ? trimmed : null;
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank() || "null".equals(value)) {
            return null;
        }
        return value.trim();
    }

    private record Score(int total, String level, List<Map<String, Object>> factors) {
    }
}
