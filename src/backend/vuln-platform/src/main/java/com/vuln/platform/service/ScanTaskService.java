package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.IngestResult;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.ScanFinding;
import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.SyncJob;
import com.vuln.platform.domain.RegulatoryVuln;
import com.vuln.platform.domain.RegulatoryVulnHit;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.RawFindingRepository;
import com.vuln.platform.repository.RegulatoryVulnHitRepository;
import com.vuln.platform.repository.RegulatoryVulnRepository;
import com.vuln.platform.repository.ScanFindingRepository;
import com.vuln.platform.repository.ScanTaskRepository;
import com.vuln.platform.repository.SyncJobRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.repository.TaskGatePolicyRepository;
import com.vuln.platform.repository.ToolInstanceRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.util.TaskRepoCreds;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Predicate;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class ScanTaskService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final ScanTaskRepository scanTaskRepository;
    private final ScanFindingRepository scanFindingRepository;
    private final SyncJobRepository syncJobRepository;
    private final RawFindingRepository rawFindingRepository;
    private final SysUserRepository sysUserRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final AssetVersionService assetVersionService;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final RegulatoryVulnHitRepository regulatoryVulnHitRepository;
    private final RegulatoryVulnRepository regulatoryVulnRepository;
    private final DataScopeService dataScopeService;
    private final ToolInstanceRepository toolInstanceRepository;
    private final TaskGatePolicyRepository taskGatePolicyRepository;

    @Transactional(readOnly = true)
    public Page<Map<String, Object>> search(String keyword,
                                            String status,
                                            String toolInstanceId,
                                            Long createdBy,
                                            Long projectAssetId,
                                            Long appSystemId,
                                            Long appSubsystemId,
                                            String createdFrom,
                                            String createdTo,
                                            String gateResult,
                                            String gateFrom,
                                            String gateTo,
                                            boolean postureScope,
                                            int page,
                                            int size,
                                            Long userId) {
        int safeSize = Math.min(Math.max(size, 1), 200);
        int safePage = Math.max(page, 0);
        OffsetDateTime from = parseDayStart(createdFrom);
        OffsetDateTime to = parseDayEnd(createdTo);
        OffsetDateTime gateStart = parseDayStart(gateFrom);
        OffsetDateTime gateEnd = parseDayEnd(gateTo);
        DataScopeService.EffectiveScope scope = userId == null
                ? DataScopeService.EffectiveScope.allAccess()
                : dataScopeService.resolveForUser(userId);

        Specification<ScanTask> spec = (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            if (keyword != null && !keyword.isBlank()) {
                String like = "%" + keyword.trim().toLowerCase(Locale.ROOT) + "%";
                preds.add(cb.or(
                        cb.like(cb.lower(root.get("name")), like),
                        cb.like(cb.lower(root.get("toolInstanceId")), like),
                        cb.like(cb.lower(cb.coalesce(root.get("taskNo"), "")), like),
                        cb.like(cb.lower(root.get("id").as(String.class)), like)
                ));
            }
            if (status != null && !status.isBlank()) {
                preds.add(cb.equal(cb.upper(root.get("status")), status.trim().toUpperCase(Locale.ROOT)));
            }
            if (toolInstanceId != null && !toolInstanceId.isBlank()) {
                preds.add(cb.equal(root.get("toolInstanceId"), toolInstanceId.trim()));
            }
            if (createdBy != null) {
                preds.add(cb.equal(root.get("createdBy"), createdBy));
            }
            if (projectAssetId != null) {
                preds.add(cb.equal(root.get("projectAssetId"), projectAssetId));
            }
            if (appSystemId != null) {
                preds.add(cb.equal(root.get("appSystemId"), appSystemId));
            }
            if (appSubsystemId != null) {
                preds.add(cb.equal(root.get("appSubsystemId"), appSubsystemId));
            }
            if (from != null) {
                preds.add(cb.greaterThanOrEqualTo(root.get("createdAt"), from));
            }
            if (to != null) {
                preds.add(cb.lessThanOrEqualTo(root.get("createdAt"), to));
            }
            if (gateResult != null && !gateResult.isBlank()) {
                preds.add(cb.equal(cb.upper(root.get("gateResult")), gateResult.trim().toUpperCase(Locale.ROOT)));
            }
            if (gateStart != null || gateEnd != null) {
                Expression<OffsetDateTime> evaluated = cb.coalesce(root.get("gateEvaluatedAt"), root.get("finishedAt"));
                Expression<OffsetDateTime> when = cb.coalesce(evaluated, root.get("createdAt"));
                if (gateStart != null) {
                    preds.add(cb.greaterThanOrEqualTo(when, gateStart));
                }
                if (gateEnd != null) {
                    preds.add(cb.lessThanOrEqualTo(when, gateEnd));
                }
            }
            if (postureScope && !scope.all()) {
                preds.add(cb.or(
                        root.get("projectAssetId").in(emptyIds(scope.projectIds())),
                        root.get("appSystemId").in(emptyIds(scope.appSystemIds())),
                        root.get("appSubsystemId").in(emptyIds(scope.appSubsystemIds()))
                ));
            }
            return cb.and(preds.toArray(new Predicate[0]));
        };
        PageRequest pr = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "id"));
        if (scope.all() || postureScope) {
            return scanTaskRepository.findAll(spec, pr).map(this::toView);
        }
        List<ScanTask> visible = scanTaskRepository.findAll(spec, Sort.by(Sort.Direction.DESC, "id")).stream()
                .filter(t -> dataScopeService.isScanTaskVisible(t, scope, userId))
                .toList();
        int fromIdx = Math.min(safePage * safeSize, visible.size());
        int toIdx = Math.min(fromIdx + safeSize, visible.size());
        List<Map<String, Object>> slice = visible.subList(fromIdx, toIdx).stream().map(this::toView).toList();
        return new PageImpl<>(slice, pr, visible.size());
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(Long id, Long userId) {
        return toView(requireAccessible(id, userId));
    }

    /**
     * 任务执行详情：基本信息、同步统计、本次扫描发现、待跟踪（仍为 PENDING）漏洞。
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getDetail(Long id, Long userId) {
        ScanTask task = requireAccessible(id, userId);
        List<ScanFinding> findings = scanFindingRepository.findByScanTaskId(id);
        List<SyncJob> jobs = syncJobRepository.findByScanTaskIdOrderByIdDesc(id);

        java.util.Set<Long> vulnIds = new java.util.LinkedHashSet<>();
        for (ScanFinding f : findings) {
            if (f.getVulnerabilityId() != null) {
                vulnIds.add(f.getVulnerabilityId());
            }
        }
        Map<Long, Vulnerability> vulnById = new LinkedHashMap<>();
        if (!vulnIds.isEmpty()) {
            for (Vulnerability v : vulnerabilityRepository.findAllById(vulnIds)) {
                vulnById.put(v.getId(), v);
            }
        }

        Long latestJobId = jobs.isEmpty() ? null : jobs.get(0).getId();

        List<Map<String, Object>> allFindingViews = new ArrayList<>();
        List<Map<String, Object>> currentFindingViews = new ArrayList<>();
        List<Map<String, Object>> pendingTrack = new ArrayList<>();
        List<Map<String, Object>> baselineHits = new ArrayList<>();
        List<Map<String, Object>> whitelistHits = new ArrayList<>();
        List<Map<String, Object>> regulatoryHits = new ArrayList<>();
        java.util.Set<Long> pendingSeen = new java.util.LinkedHashSet<>();
        java.util.Set<Long> baselineSeen = new java.util.LinkedHashSet<>();
        java.util.Set<Long> whitelistSeen = new java.util.LinkedHashSet<>();
        java.util.Set<Long> regulatorySeen = new java.util.LinkedHashSet<>();
        Map<Long, List<Map<String, Object>>> catalogsByVuln = loadRegulatoryCatalogs(vulnIds);
        for (ScanFinding f : findings) {
            Vulnerability v = f.getVulnerabilityId() == null ? null : vulnById.get(f.getVulnerabilityId());
            Map<String, Object> row = toFindingView(f, v);
            allFindingViews.add(row);
            boolean fromLatestJob = latestJobId != null && latestJobId.equals(f.getSyncJobId());
            if (fromLatestJob) {
                currentFindingViews.add(row);
            }
            if (v != null && VulnTrackExemption.isPendingTrack(v)
                    && pendingSeen.add(v.getId())) {
                pendingTrack.add(toPendingView(v));
            }
            if (v != null && v.isInBaseline() && baselineSeen.add(v.getId())) {
                baselineHits.add(toPendingView(v));
            }
            if (v != null && VulnTrackExemption.isWhitelistedEffective(v) && whitelistSeen.add(v.getId())) {
                whitelistHits.add(toPendingView(v));
            }
            if (v != null && regulatorySeen.add(v.getId())) {
                List<Map<String, Object>> catalogs = catalogsByVuln.get(v.getId());
                boolean hit = v.isRegulatory() || (catalogs != null && !catalogs.isEmpty());
                if (hit) {
                    regulatoryHits.add(toRegulatoryView(v, catalogs));
                }
            }
        }

        // 顶部统计取「最近一次同步作业」；发现总数仍为该任务累计 scan_finding
        int inserted = 0, updated = 0, skipped = 0, rejected = 0, autoClosed = 0;
        if (!jobs.isEmpty()) {
            SyncJob last = jobs.get(0); // findByScanTaskIdOrderByIdDesc
            inserted = last.getInsertedCount();
            updated = last.getUpdatedCount();
            skipped = last.getSkippedCount();
            rejected = last.getRejectedCount();
            autoClosed = last.getAutoClosedCount();
        }
        List<Map<String, Object>> jobViews = new ArrayList<>();
        for (SyncJob j : jobs) {
            Map<String, Object> jm = new LinkedHashMap<>();
            jm.put("id", j.getId());
            jm.put("status", j.getStatus());
            jm.put("insertedCount", j.getInsertedCount());
            jm.put("updatedCount", j.getUpdatedCount());
            jm.put("skippedCount", j.getSkippedCount());
            jm.put("rejectedCount", j.getRejectedCount());
            jm.put("autoClosedCount", j.getAutoClosedCount());
            jm.put("gateResult", j.getGateResult());
            putGatePolicyView(jm, j.getGatePolicyId(), j.getGatePolicyIds());
            jm.put("gateReason", j.getGateReason());
            jm.put("gateHitCount", j.getGateHitCount());
            jm.put("gateEvaluatedAt", j.getGateEvaluatedAt());
            jm.put("createdAt", j.getCreatedAt());
            jm.put("finishedAt", j.getFinishedAt());
            jobViews.add(jm);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("task", toView(task));
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("findingCount", allFindingViews.size());
        summary.put("currentFindingCount", currentFindingViews.size());
        summary.put("pendingTrackCount", pendingTrack.size());
        summary.put("baselineHitCount", baselineHits.size());
        summary.put("whitelistHitCount", whitelistHits.size());
        summary.put("regulatoryHitCount", regulatoryHits.size());
        summary.put("inserted", inserted);
        summary.put("updated", updated);
        summary.put("skipped", skipped);
        summary.put("rejected", rejected);
        summary.put("autoClosed", autoClosed);
        summary.put("gateResult", task.getGateResult());
        putGatePolicyView(summary, task.getGatePolicyId(), task.getGatePolicyIds());
        summary.put("gateReason", task.getGateReason());
        summary.put("gateHitCount", task.getGateHitCount());
        out.put("summary", summary);
        out.put("syncJobs", jobViews);
        // 兼容旧字段：findings = 最近一次同步作业拉到的发现；allFindings = 任务累计全量
        out.put("findings", currentFindingViews);
        out.put("allFindings", allFindingViews);
        out.put("pendingTrack", pendingTrack);
        out.put("baselineHits", baselineHits);
        out.put("whitelistHits", whitelistHits);
        out.put("regulatoryHits", regulatoryHits);
        return out;
    }

    private Map<Long, List<Map<String, Object>>> loadRegulatoryCatalogs(java.util.Set<Long> vulnIds) {
        Map<Long, List<Map<String, Object>>> out = new LinkedHashMap<>();
        if (vulnIds == null || vulnIds.isEmpty()) {
            return out;
        }
        List<RegulatoryVulnHit> hits = regulatoryVulnHitRepository.findByVulnerabilityIdIn(vulnIds);
        if (hits.isEmpty()) {
            return out;
        }
        Set<Long> catalogIds = new LinkedHashSet<>();
        for (RegulatoryVulnHit h : hits) {
            catalogIds.add(h.getRegulatoryId());
        }
        Map<Long, RegulatoryVuln> catalogs = new LinkedHashMap<>();
        for (RegulatoryVuln c : regulatoryVulnRepository.findAllById(catalogIds)) {
            catalogs.put(c.getId(), c);
        }
        for (RegulatoryVulnHit h : hits) {
            RegulatoryVuln c = catalogs.get(h.getRegulatoryId());
            if (c == null) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", c.getId());
            item.put("regNo", c.getRegNo());
            item.put("title", c.getTitle());
            item.put("sourceType", c.getSourceType());
            item.put("sourceTypeLabel", RegulatoryCatalog.sourceLabel(c.getSourceType()));
            item.put("matchType", h.getMatchType());
            item.put("matchTypeLabel", RegulatoryCatalog.matchLabel(h.getMatchType()));
            out.computeIfAbsent(h.getVulnerabilityId(), k -> new ArrayList<>()).add(item);
        }
        return out;
    }

    private static Map<String, Object> toFindingView(ScanFinding f, Vulnerability v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.getId());
        m.put("title", f.getTitle());
        m.put("severityLevel", f.getSeverityLevel());
        m.put("vendorVulnId", f.getVendorVulnId());
        m.put("cveId", f.getCveId());
        m.put("ingestResult", f.getIngestResult() == null ? null : f.getIngestResult().name());
        m.put("vulnerabilityId", f.getVulnerabilityId());
        m.put("matchKey", f.getMatchKey());
        m.put("createdAt", f.getCreatedAt());
        if (v != null) {
            m.put("vulnNo", v.getVulnNo() != null ? v.getVulnNo() : com.vuln.platform.util.BizNos.vulnNo(v.getId(), v.getCreatedAt()));
            m.put("dispositionStatus", v.getDispositionStatus());
            m.put("location", v.getLocation());
            m.put("vulnType", v.getVulnType());
            m.put("inBaseline", v.isInBaseline());
            m.put("whitelisted", VulnTrackExemption.isWhitelistedEffective(v));
            m.put("regulatory", v.isRegulatory());
        } else {
            m.put("dispositionStatus", null);
            m.put("location", null);
            m.put("vulnType", null);
            m.put("inBaseline", false);
            m.put("whitelisted", false);
            m.put("regulatory", false);
        }
        return m;
    }

    private static Map<String, Object> toPendingView(Vulnerability v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("vulnNo", v.getVulnNo() != null ? v.getVulnNo() : com.vuln.platform.util.BizNos.vulnNo(v.getId(), v.getCreatedAt()));
        m.put("title", v.getTitle());
        m.put("severityLevel", v.getSeverityLevel());
        m.put("dispositionStatus", v.getDispositionStatus());
        m.put("vendorVulnId", v.getVendorVulnId());
        m.put("cveId", v.getCveId());
        m.put("location", v.getLocation());
        m.put("vulnType", v.getVulnType());
        m.put("updatedAt", v.getUpdatedAt());
        m.put("inBaseline", v.isInBaseline());
        m.put("whitelisted", v.isWhitelisted());
        return m;
    }

    private static Map<String, Object> toRegulatoryView(Vulnerability v, List<Map<String, Object>> catalogs) {
        Map<String, Object> m = toPendingView(v);
        m.put("regulatory", true);
        m.put("regulatorySource", v.getRegulatorySource());
        m.put("regulatorySourceLabel", RegulatoryCatalog.sourceLabel(v.getRegulatorySource()));
        List<Map<String, Object>> items = catalogs == null ? List.of() : catalogs;
        m.put("catalogs", items);
        List<String> nos = new ArrayList<>();
        for (Map<String, Object> c : items) {
            Object no = c.get("regNo");
            if (no != null && !String.valueOf(no).isBlank()) {
                nos.add(String.valueOf(no));
            }
        }
        m.put("regulatoryNos", String.join("、", nos));
        if (!items.isEmpty()) {
            m.put("regulatoryId", items.get(0).get("id"));
        }
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    /**
     * 创建或更新暂存任务：不启动扫描，关闭后可继续填写。
     */
    @Transactional
    public Map<String, Object> saveDraft(Map<String, Object> body, Long userId) {
        Map<String, Object> payload = body == null ? Map.of() : body;
        Long id = longOrNull(payload.get("id"));
        ScanTask task;
        if (id != null) {
            task = requireAccessible(id, userId);
            String status = task.getStatus() == null ? "" : task.getStatus().toUpperCase(Locale.ROOT);
            if ("RUNNING".equals(status)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "任务执行中，无法暂存");
            }
            if (!"DRAFT".equals(status)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅暂存中的任务可继续暂存，已执行任务请用编辑保存");
            }
        } else {
            task = new ScanTask();
            task.setStatus("DRAFT");
            task.setCreatedBy(userId);
            task.setCreatedAt(OffsetDateTime.now());
            task.setName("未命名草稿");
        }
        applyEditableFields(task, payload, userId, true);
        task.setStatus("DRAFT");
        task.setScanPhase(null);
        task.markHandledBy(userId);
        return toView(scanTaskRepository.save(task));
    }

    @Transactional
    public Map<String, Object> update(Long id, Map<String, Object> body, Long userId) {
        ScanTask task = requireAccessible(id, userId);
        String status = task.getStatus() == null ? "" : task.getStatus().toUpperCase(Locale.ROOT);
        if ("RUNNING".equals(status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "任务执行中，无法编辑；请待结束后再改或失败后重新执行");
        }
        applyEditableFields(task, body, userId, "DRAFT".equals(status));
        task.markHandledBy(userId);
        return toView(scanTaskRepository.save(task));
    }

    private void applyEditableFields(ScanTask task, Map<String, Object> body, Long userId, boolean draft) {
        if (body.containsKey("name")) {
            String name = str(body.get("name"));
            if (name == null) {
                if (!draft) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "任务名称不能为空");
                }
                task.setName("未命名草稿");
            } else {
                task.setName(name);
            }
        } else if (draft && (task.getName() == null || task.getName().isBlank())) {
            task.setName("未命名草稿");
        }
        if (body.containsKey("toolInstanceId")) {
            String code = str(body.get("toolInstanceId"));
            if (code == null) {
                if (!draft) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "工具实例不能为空");
                }
                task.setToolInstanceId(null);
            } else {
                task.setToolInstanceId(code);
            }
        }
        if (body.containsKey("repoType")) {
            String rt = str(body.get("repoType"));
            if (rt != null) {
                task.setRepoType(rt.toUpperCase(Locale.ROOT).startsWith("SVN") ? "SVN" : "GIT");
            } else {
                task.setRepoType(null);
            }
        }
        if (body.containsKey("repoUrl")) {
            task.setRepoUrl(str(body.get("repoUrl")));
        }
        if (body.containsKey("repoBranch")) {
            task.setRepoBranch(str(body.get("repoBranch")));
        }
        if (body.containsKey("repoUsername") || body.containsKey("repoPassword")) {
            String user = body.containsKey("repoUsername")
                    ? str(body.get("repoUsername"))
                    : task.getRepoUsername();
            String pass;
            if (!body.containsKey("repoPassword")) {
                pass = "******";
            } else if (body.get("repoPassword") == null) {
                pass = "";
            } else {
                pass = String.valueOf(body.get("repoPassword"));
            }
            var instance = task.getToolInstanceId() == null
                    ? null
                    : toolInstanceRepository.findByCode(task.getToolInstanceId()).orElse(null);
            TaskRepoCreds.applyUserOverride(task, instance, user, pass, true);
        }
        if (body.containsKey("sonarProjectKey")) {
            task.setSonarProjectKey(str(body.get("sonarProjectKey")));
        }

        boolean scopeTouched = body.containsKey("projectAssetId")
                || body.containsKey("appSystemId")
                || body.containsKey("appSubsystemId")
                || body.containsKey("appSystemVersionId")
                || body.containsKey("appSubsystemVersionId");
        if (scopeTouched) {
            if (body.containsKey("projectAssetId")) {
                task.setProjectAssetId(longOrNull(body.get("projectAssetId")));
            }
            if (body.containsKey("appSystemId")) {
                task.setAppSystemId(longOrNull(body.get("appSystemId")));
            }
            if (body.containsKey("appSubsystemId")) {
                task.setAppSubsystemId(longOrNull(body.get("appSubsystemId")));
            }
            Long sysVerId = body.containsKey("appSystemVersionId")
                    ? longOrNull(body.get("appSystemVersionId")) : task.getAppSystemVersionId();
            Long subVerId = body.containsKey("appSubsystemVersionId")
                    ? longOrNull(body.get("appSubsystemVersionId")) : task.getAppSubsystemVersionId();
            if (task.getAppSystemId() != null) {
                var sv = assetVersionService.resolveSystemVersion(task.getAppSystemId(),
                        body.containsKey("appSystemVersionId") ? sysVerId : null);
                if (sv != null) {
                    task.setAppSystemVersionId(sv.getId());
                    task.setAppSystemVersion(sv.getVersion());
                } else {
                    task.setAppSystemVersionId(null);
                    task.setAppSystemVersion(null);
                }
            } else {
                task.setAppSystemVersionId(null);
                task.setAppSystemVersion(null);
            }
            if (task.getAppSubsystemId() != null) {
                var ssv = assetVersionService.resolveSubsystemVersion(task.getAppSubsystemId(),
                        body.containsKey("appSubsystemVersionId") ? subVerId : null);
                if (ssv != null) {
                    task.setAppSubsystemVersionId(ssv.getId());
                    task.setAppSubsystemVersion(ssv.getVersion());
                } else {
                    task.setAppSubsystemVersionId(null);
                    task.setAppSubsystemVersion(null);
                }
            } else {
                task.setAppSubsystemVersionId(null);
                task.setAppSubsystemVersion(null);
            }
            if (task.getProjectAssetId() != null || task.getAppSystemId() != null || task.getAppSubsystemId() != null) {
                dataScopeService.requireAssetsAssignable(userId,
                        task.getProjectAssetId(), task.getAppSystemId(), task.getAppSubsystemId());
            }
        }
    }

    private static Long longOrNull(Object o) {
        if (o == null || "".equals(String.valueOf(o).trim())) {
            return null;
        }
        if (o instanceof Number n) {
            return n.longValue();
        }
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    @Transactional
    public void delete(Long id, Long userId) {
        requireAccessible(id, userId);
        deleteCascade(id);
    }

    @Transactional
    public Map<String, Object> deleteBatch(List<Long> ids, Long userId) {
        if (ids == null || ids.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择要删除的任务");
        }
        int n = 0;
        for (Long id : ids) {
            if (id == null) {
                continue;
            }
            ScanTask task = scanTaskRepository.findById(id).orElse(null);
            if (task == null) {
                continue;
            }
            dataScopeService.requireScanTaskVisible(task, userId);
            deleteCascade(id);
            n++;
        }
        return Map.of("deleted", n);
    }

    private void deleteCascade(Long taskId) {
        scanFindingRepository.deleteByScanTaskId(taskId);
        syncJobRepository.deleteByScanTaskId(taskId);
        rawFindingRepository.clearScanTaskId(taskId);
        scanTaskRepository.deleteById(taskId);
    }

    public ScanTask requireAccessible(Long id, Long userId) {
        ScanTask task = scanTaskRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        dataScopeService.requireScanTaskVisible(task, userId);
        return task;
    }

    private Map<String, Object> toView(ScanTask t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.getId());
        m.put("taskNo", t.getTaskNo() != null ? t.getTaskNo() : com.vuln.platform.util.BizNos.taskNo(t.getId(), t.getCreatedAt()));
        m.put("name", t.getName());
        m.put("toolInstanceId", t.getToolInstanceId());
        m.put("status", t.getStatus());
        m.put("errorMessage", t.getErrorMessage());
        m.put("createdBy", t.getCreatedBy());
        m.put("createdByName", resolveUserName(t.getCreatedBy()));
        m.put("lastHandledBy", t.getLastHandledBy());
        m.put("lastHandledByName", resolveUserName(t.getLastHandledBy()));
        m.put("lastHandledAt", t.getLastHandledAt());
        m.put("projectAssetId", t.getProjectAssetId());
        m.put("projectAssetName", resolveProjectName(t.getProjectAssetId()));
        m.put("appSystemId", t.getAppSystemId());
        m.put("appSystemName", resolveSystemName(t.getAppSystemId()));
        m.put("appSubsystemId", t.getAppSubsystemId());
        m.put("appSubsystemName", resolveSubsystemName(t.getAppSubsystemId()));
        m.put("appSystemVersionId", t.getAppSystemVersionId());
        m.put("appSystemVersion", t.getAppSystemVersion());
        m.put("appSubsystemVersionId", t.getAppSubsystemVersionId());
        m.put("appSubsystemVersion", t.getAppSubsystemVersion());
        m.put("repoType", t.getRepoType());
        m.put("repoUrl", t.getRepoUrl());
        m.put("repoBranch", t.getRepoBranch());
        m.put("repoUsername", t.getRepoUsername());
        boolean hasPwd = t.getRepoPassword() != null && !t.getRepoPassword().isBlank();
        m.put("hasRepoPassword", hasPwd);
        m.put("repoPassword", hasPwd ? "******" : null);
        m.put("sonarProjectKey", t.getSonarProjectKey());
        m.put("scanPhase", t.getScanPhase());
        m.put("startedAt", t.getStartedAt());
        m.put("finishedAt", t.getFinishedAt());
        m.put("createdAt", t.getCreatedAt());
        m.put("gateResult", t.getGateResult());
        putGatePolicyView(m, t.getGatePolicyId(), t.getGatePolicyIds());
        m.put("gateReason", t.getGateReason());
        m.put("gateHitCount", t.getGateHitCount());
        m.put("gateEvaluatedAt", t.getGateEvaluatedAt());
        return m;
    }

    private String resolveUserName(Long userId) {
        if (userId == null) {
            return null;
        }
        return sysUserRepository.findById(userId)
                .map(u -> {
                    String dn = u.getDisplayName();
                    if (dn != null && !dn.isBlank()) {
                        return dn;
                    }
                    return u.getUsername();
                })
                .orElse(null);
    }

    private String resolveGatePolicyName(Long policyId) {
        if (policyId == null) {
            return null;
        }
        return taskGatePolicyRepository.findById(policyId)
                .map(p -> p.getName() == null || p.getName().isBlank() ? "#" + p.getId() : p.getName())
                .orElse(null);
    }

    private void putGatePolicyView(Map<String, Object> m, Long policyId, List<?> policyIds) {
        List<Long> ids = new ArrayList<>();
        if (policyIds != null) {
            for (Object o : policyIds) {
                if (o instanceof Number n) {
                    ids.add(n.longValue());
                }
            }
        }
        if (ids.isEmpty() && policyId != null) {
            ids.add(policyId);
        }
        List<String> names = new ArrayList<>();
        for (Long id : ids) {
            String n = resolveGatePolicyName(id);
            if (n != null) {
                names.add(n);
            }
        }
        m.put("gatePolicyId", ids.isEmpty() ? policyId : ids.get(0));
        m.put("gatePolicyIds", ids);
        m.put("gatePolicyNames", names);
        m.put("gatePolicyName", names.isEmpty() ? resolveGatePolicyName(policyId) : String.join("、", names));
    }

    private String resolveProjectName(Long id) {
        if (id == null) {
            return null;
        }
        return projectAssetRepository.findById(id).map(ProjectAsset::getName).orElse(null);
    }

    private String resolveSystemName(Long id) {
        if (id == null) {
            return null;
        }
        return appSystemRepository.findById(id).map(AppSystem::getName).orElse(null);
    }

    private String resolveSubsystemName(Long id) {
        if (id == null) {
            return null;
        }
        return appSubsystemRepository.findById(id).map(AppSubsystem::getName).orElse(null);
    }

    private static OffsetDateTime parseDayStart(String day) {
        if (day == null || day.isBlank()) {
            return null;
        }
        try {
            return LocalDate.parse(day.trim()).atStartOfDay(ZONE).toOffsetDateTime();
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static OffsetDateTime parseDayEnd(String day) {
        if (day == null || day.isBlank()) {
            return null;
        }
        try {
            return LocalDate.parse(day.trim()).plusDays(1).atStartOfDay(ZONE).toOffsetDateTime().minusNanos(1);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static Collection<Long> emptyIds(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of(-1L);
        }
        return ids;
    }
}
