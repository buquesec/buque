package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.VulnWhitelistAttachmentRepository;
import com.vuln.platform.repository.VulnWhitelistRuleRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class VulnWhitelistService {

    private static final AtomicLong SEQ = new AtomicLong(System.currentTimeMillis() % 100000);

    private final VulnWhitelistRuleRepository ruleRepository;
    private final VulnWhitelistAttachmentRepository attachmentRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final com.vuln.platform.storage.StoredFiles storedFiles;

    private static final long MAX_ATTACH_BYTES = 20L * 1024 * 1024;
    /** 与工单附件同一套类型和 20MB，证明材料单独放在 whitelist-attachments。 */
    private static final Set<String> ATTACH_EXT = Set.of(
            "pdf", "png", "jpg", "jpeg", "gif", "webp", "doc", "docx",
            "xls", "xlsx", "txt", "log", "zip", "7z", "rar");

    public Page<VulnWhitelistRule> search(String status, String keyword, Pageable pageable) {
        return ruleRepository.search(blankToNull(status), blankToNull(keyword), pageable);
    }

    public VulnWhitelistRule get(Long id) {
        return ruleRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "whitelist rule not found"));
    }

    @Transactional
    public VulnWhitelistRule createSingleVuln(Long vulnerabilityId, OffsetDateTime expiresAt, String reason,
                                              boolean allowPermanent, SysUser actor) {
        return createSingleVuln(vulnerabilityId, expiresAt, reason, allowPermanent, actor, null, null, null);
    }

    @Transactional
    public VulnWhitelistRule createSingleVuln(Long vulnerabilityId, OffsetDateTime expiresAt, String reason,
                                              boolean allowPermanent, SysUser actor,
                                              ScopeType preferredScopeType, Long preferredSystemId,
                                              Long preferredSubsystemId) {
        if (reason == null || reason.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "reason required");
        }
        if (expiresAt == null && !allowPermanent) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "permanent whitelist requires permission");
        }
        Vulnerability v = vulnerabilityRepository.findById(vulnerabilityId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "vulnerability not found"));
        if (v.getDeletedAt() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vulnerability deleted");
        }

        ScopeType scopeType;
        Long projectId = v.getProjectAssetId();
        Long systemId = v.getAppSystemId();
        Long subsystemId = v.getAppSubsystemId();

        if (preferredScopeType != null) {
            scopeType = preferredScopeType;
            if (scopeType == ScopeType.APP_SUBSYSTEM) {
                if (preferredSubsystemId == null) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择系统模块");
                }
                if (v.getAppSubsystemId() == null || !preferredSubsystemId.equals(v.getAppSubsystemId())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "所选漏洞不在该系统模块范围内");
                }
                subsystemId = preferredSubsystemId;
                systemId = appSubsystemRepository.findById(preferredSubsystemId)
                        .map(AppSubsystem::getAppSystemId)
                        .orElse(v.getAppSystemId());
                projectId = null;
            } else if (scopeType == ScopeType.APP_SYSTEM) {
                if (preferredSystemId == null) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择应用系统");
                }
                if (v.getAppSystemId() == null || !preferredSystemId.equals(v.getAppSystemId())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "所选漏洞不在该应用系统范围内");
                }
                systemId = preferredSystemId;
                subsystemId = null;
                projectId = null;
            } else {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单条加白仅支持应用系统或系统模块范围");
            }
        } else if (subsystemId != null) {
            scopeType = ScopeType.APP_SUBSYSTEM;
        } else if (systemId != null) {
            scopeType = ScopeType.APP_SYSTEM;
        } else if (projectId != null) {
            scopeType = ScopeType.PROJECT;
        } else {
            scopeType = ScopeType.APP_SUBSYSTEM;
        }

        OffsetDateTime now = OffsetDateTime.now();
        VulnWhitelistRule rule = new VulnWhitelistRule();
        rule.setRuleNo(nextRuleNo(now));
        rule.setTitle(v.getTitle() != null && !v.getTitle().isBlank()
                ? ("单条加白 · " + truncate(v.getTitle(), 80))
                : ("单条加白 #" + vulnerabilityId));
        rule.setScopeType(scopeType);
        rule.setScopeProjectId(projectId);
        rule.setScopeAppSystemId(systemId);
        rule.setScopeAppSubsystemId(subsystemId);
        rule.setMatchType("SINGLE_VULN");
        rule.setMatchVulnerabilityId(vulnerabilityId);
        rule.setExpiresAt(expiresAt);
        rule.setReason(reason.trim());
        rule.setStatus("ACTIVE");
        rule.setCreatedBy(actor != null ? actor.getId() : null);
        rule.setCreatedAt(now);
        rule = ruleRepository.save(rule);

        applyRuleToVuln(v, rule);
        return rule;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    @Transactional
    public List<VulnWhitelistRule> createRulesForSystems(
            List<Long> systemIds, String matchType, String matchCve, String matchVendorVulnId,
            String matchFingerprint, String matchVulnType, String matchToolInstanceId,
            Long matchVulnerabilityId, OffsetDateTime expiresAt, String reason, String title,
            boolean allowPermanent, SysUser actor) {
        if (systemIds == null || systemIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个应用系统");
        }
        List<Long> distinct = systemIds.stream().filter(Objects::nonNull).distinct().toList();
        if (distinct.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个应用系统");
        }
        List<VulnWhitelistRule> created = new ArrayList<>();
        for (Long sid : distinct) {
            if (!appSystemRepository.existsById(sid)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "应用系统不存在: " + sid);
            }
            created.add(createRule(
                    ScopeType.APP_SYSTEM,
                    null,
                    sid,
                    null,
                    matchType,
                    matchCve,
                    matchVendorVulnId,
                    matchFingerprint,
                    matchVulnType,
                    matchToolInstanceId,
                    matchVulnerabilityId,
                    expiresAt,
                    reason,
                    title,
                    allowPermanent,
                    actor));
        }
        return created;
    }

    @Transactional
    public List<VulnWhitelistRule> createSingleVulnsBatch(
            List<Long> vulnerabilityIds, OffsetDateTime expiresAt, String reason, boolean allowPermanent,
            SysUser actor, ScopeType scopeType, List<Long> systemIds, List<Long> subsystemIds) {
        if (vulnerabilityIds == null || vulnerabilityIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个漏洞");
        }
        if (scopeType == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopeType required");
        }
        List<Long> vulnIds = vulnerabilityIds.stream().filter(Objects::nonNull).distinct().toList();
        Set<Long> systemSet = systemIds == null ? Set.of()
                : systemIds.stream().filter(Objects::nonNull).collect(Collectors.toCollection(LinkedHashSet::new));
        Set<Long> subsystemSet = subsystemIds == null ? Set.of()
                : subsystemIds.stream().filter(Objects::nonNull).collect(Collectors.toCollection(LinkedHashSet::new));
        if (scopeType == ScopeType.APP_SYSTEM && systemSet.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个应用系统");
        }
        if (scopeType == ScopeType.APP_SUBSYSTEM && subsystemSet.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个系统模块");
        }
        List<VulnWhitelistRule> created = new ArrayList<>();
        for (Long vid : vulnIds) {
            Vulnerability v = vulnerabilityRepository.findById(vid)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "vulnerability not found: " + vid));
            if (scopeType == ScopeType.APP_SYSTEM) {
                if (v.getAppSystemId() == null || !systemSet.contains(v.getAppSystemId())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "漏洞 #" + vid + " 不在所选应用系统范围内");
                }
                created.add(createSingleVuln(vid, expiresAt, reason, allowPermanent, actor,
                        ScopeType.APP_SYSTEM, v.getAppSystemId(), null));
            } else if (scopeType == ScopeType.APP_SUBSYSTEM) {
                if (v.getAppSubsystemId() == null || !subsystemSet.contains(v.getAppSubsystemId())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "漏洞 #" + vid + " 不在所选系统模块范围内");
                }
                created.add(createSingleVuln(vid, expiresAt, reason, allowPermanent, actor,
                        ScopeType.APP_SUBSYSTEM, null, v.getAppSubsystemId()));
            } else {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单条加白仅支持应用系统或系统模块范围");
            }
        }
        return created;
    }

    @Transactional
    public List<VulnWhitelistRule> createRulesForSubsystems(
            List<Long> subsystemIds, String matchType, String matchCve, String matchVendorVulnId,
            String matchFingerprint, String matchVulnType, String matchToolInstanceId,
            Long matchVulnerabilityId, OffsetDateTime expiresAt, String reason, String title,
            boolean allowPermanent, SysUser actor) {
        if (subsystemIds == null || subsystemIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个系统模块");
        }
        List<Long> distinct = subsystemIds.stream().filter(Objects::nonNull).distinct().toList();
        if (distinct.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一个系统模块");
        }
        List<VulnWhitelistRule> created = new ArrayList<>();
        for (Long sid : distinct) {
            AppSubsystem sub = appSubsystemRepository.findById(sid)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统模块不存在: " + sid));
            created.add(createRule(
                    ScopeType.APP_SUBSYSTEM,
                    null,
                    sub.getAppSystemId(),
                    sid,
                    matchType,
                    matchCve,
                    matchVendorVulnId,
                    matchFingerprint,
                    matchVulnType,
                    matchToolInstanceId,
                    matchVulnerabilityId,
                    expiresAt,
                    reason,
                    title,
                    allowPermanent,
                    actor));
        }
        return created;
    }

    @Transactional
    public VulnWhitelistRule createRule(ScopeType scopeType, Long scopeProjectId, Long scopeAppSystemId,
                                        Long scopeAppSubsystemId, String matchType, String matchCve,
                                        String matchVendorVulnId, String matchFingerprint, String matchVulnType,
                                        String matchToolInstanceId, Long matchVulnerabilityId,
                                        OffsetDateTime expiresAt, String reason, String title,
                                        boolean allowPermanent, SysUser actor) {
        if (reason == null || reason.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "reason required");
        }
        if (expiresAt == null && !allowPermanent) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "permanent whitelist requires permission");
        }
        if (scopeType == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopeType required");
        }
        if (scopeType == ScopeType.APP_SUBSYSTEM && scopeAppSubsystemId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择系统模块");
        }
        if (scopeType == ScopeType.APP_SYSTEM && scopeAppSystemId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择应用系统");
        }
        if (scopeType == ScopeType.PROJECT && scopeProjectId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择项目");
        }
        String mt = matchType == null ? "" : matchType.trim().toUpperCase();
        if (mt.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "matchType required");
        }

        OffsetDateTime now = OffsetDateTime.now();
        VulnWhitelistRule rule = new VulnWhitelistRule();
        rule.setRuleNo(nextRuleNo(now));
        rule.setTitle(title != null && !title.isBlank() ? title.trim() : mt);
        rule.setScopeType(scopeType);
        rule.setScopeProjectId(scopeProjectId);
        rule.setScopeAppSystemId(scopeAppSystemId);
        rule.setScopeAppSubsystemId(scopeAppSubsystemId);
        rule.setMatchType(mt);
        rule.setMatchCve(blankToNull(matchCve));
        rule.setMatchVendorVulnId(blankToNull(matchVendorVulnId));
        rule.setMatchFingerprint(blankToNull(matchFingerprint));
        rule.setMatchVulnType(blankToNull(matchVulnType));
        rule.setMatchToolInstanceId(blankToNull(matchToolInstanceId));
        rule.setMatchVulnerabilityId(matchVulnerabilityId);
        rule.setExpiresAt(expiresAt);
        rule.setReason(reason.trim());
        rule.setStatus("ACTIVE");
        rule.setCreatedBy(actor != null ? actor.getId() : null);
        rule.setCreatedAt(now);
        rule = ruleRepository.save(rule);

        // Apply to matching open vulns in memory batch (P1 pragmatic)
        reevaluateAffectedByRule(rule);
        return rule;
    }

    @Transactional
    public VulnWhitelistRule update(Long id, OffsetDateTime expiresAt, String reason, boolean allowPermanent,
                                    SysUser actor) {
        VulnWhitelistRule rule = get(id);
        if (!"ACTIVE".equalsIgnoreCase(rule.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "rule not active");
        }
        if (expiresAt == null && rule.getExpiresAt() != null && !allowPermanent) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "permanent whitelist requires permission");
        }
        if (expiresAt != null || allowPermanent) {
            rule.setExpiresAt(expiresAt);
        }
        if (reason != null && !reason.isBlank()) {
            rule.setReason(reason.trim());
        }
        rule = ruleRepository.save(rule);
        reevaluateAffectedByRule(rule);
        return rule;
    }

    @Transactional
    public VulnWhitelistRule revoke(Long id, SysUser actor) {
        VulnWhitelistRule rule = get(id);
        rule.setStatus("REVOKED");
        rule.setRevokedAt(OffsetDateTime.now());
        rule.setRevokedBy(actor != null ? actor.getId() : null);
        ruleRepository.save(rule);
        clearRuleFromVulns(rule.getId());
        return rule;
    }

    @Transactional
    public int expireDueRules() {
        List<VulnWhitelistRule> due = ruleRepository.findExpiredActive(OffsetDateTime.now());
        int n = 0;
        for (VulnWhitelistRule rule : due) {
            rule.setStatus("EXPIRED");
            ruleRepository.save(rule);
            clearRuleFromVulns(rule.getId());
            n++;
        }
        return n;
    }

    /** After ingest/reopen: re-match ACTIVE rules onto this vuln. */
    @Transactional
    public void evaluateAndApply(Vulnerability v) {
        if (v == null || v.getId() == null || v.getDeletedAt() != null) {
            return;
        }
        OffsetDateTime now = OffsetDateTime.now();
        List<VulnWhitelistRule> candidates = ruleRepository.findCandidateActiveRules(
                now,
                v.getId(),
                v.getCveId() == null ? "" : v.getCveId(),
                v.getVendorVulnId() == null ? "" : v.getVendorVulnId(),
                v.getFingerprint() == null ? "" : v.getFingerprint());
        for (VulnWhitelistRule rule : candidates) {
            if (!matchesScope(rule, v)) {
                continue;
            }
            if (matchesTool(rule, v)) {
                applyRuleToVuln(v, rule);
                return;
            }
        }
        // If currently marked but no rule matches, clear (e.g. rule revoked elsewhere)
        if (v.isWhitelisted() && v.getWhitelistRuleId() != null) {
            ruleRepository.findById(v.getWhitelistRuleId()).ifPresentOrElse(r -> {
                if (!"ACTIVE".equalsIgnoreCase(r.getStatus())
                        || (r.getExpiresAt() != null && !r.getExpiresAt().isAfter(now))) {
                    clearWhitelistMark(v);
                }
            }, () -> clearWhitelistMark(v));
        }
    }

    private void reevaluateAffectedByRule(VulnWhitelistRule rule) {
        if ("SINGLE_VULN".equalsIgnoreCase(rule.getMatchType()) && rule.getMatchVulnerabilityId() != null) {
            vulnerabilityRepository.findById(rule.getMatchVulnerabilityId()).ifPresent(v -> {
                if (v.getDeletedAt() == null && matchesScope(rule, v)) {
                    applyRuleToVuln(v, rule);
                }
            });
            return;
        }
        if ("CVE".equalsIgnoreCase(rule.getMatchType()) && rule.getMatchCve() != null) {
            for (Vulnerability v : vulnerabilityRepository.findByCveIdIgnoreCaseAndDeletedAtIsNull(rule.getMatchCve())) {
                if (matchesScope(rule, v) && matchesTool(rule, v)) {
                    applyRuleToVuln(v, rule);
                }
            }
        } else if ("VENDOR_VULN_ID".equalsIgnoreCase(rule.getMatchType()) && rule.getMatchVendorVulnId() != null) {
            for (Vulnerability v : vulnerabilityRepository.findByVendorVulnIdIgnoreCaseAndDeletedAtIsNull(rule.getMatchVendorVulnId())) {
                if (matchesScope(rule, v) && matchesTool(rule, v)) {
                    applyRuleToVuln(v, rule);
                }
            }
        }
    }

    private void applyRuleToVuln(Vulnerability v, VulnWhitelistRule rule) {
        v.setWhitelisted(true);
        v.setWhitelistRuleId(rule.getId());
        v.setWhitelistExpiresAt(rule.getExpiresAt());
        vulnerabilityRepository.save(v);
    }

    private void clearRuleFromVulns(Long ruleId) {
        for (Vulnerability v : vulnerabilityRepository.findByWhitelistRuleId(ruleId)) {
            clearWhitelistMark(v);
            evaluateAndApply(v);
        }
    }

    private void clearWhitelistMark(Vulnerability v) {
        v.setWhitelisted(false);
        v.setWhitelistRuleId(null);
        v.setWhitelistExpiresAt(null);
        vulnerabilityRepository.save(v);
    }

    private boolean matchesScope(VulnWhitelistRule rule, Vulnerability v) {
        return switch (rule.getScopeType()) {
            case PROJECT -> rule.getScopeProjectId() != null
                    && rule.getScopeProjectId().equals(v.getProjectAssetId());
            case APP_SYSTEM -> rule.getScopeAppSystemId() != null
                    && rule.getScopeAppSystemId().equals(v.getAppSystemId());
            case APP_SUBSYSTEM -> rule.getScopeAppSubsystemId() != null
                    && rule.getScopeAppSubsystemId().equals(v.getAppSubsystemId());
        };
    }

    private boolean matchesTool(VulnWhitelistRule rule, Vulnerability v) {
        if (rule.getMatchToolInstanceId() == null || rule.getMatchToolInstanceId().isBlank()) {
            return true;
        }
        return rule.getMatchToolInstanceId().equals(v.getToolInstanceId());
    }

    private String nextRuleNo(OffsetDateTime now) {
        String day = now.toLocalDate().format(DateTimeFormatter.BASIC_ISO_DATE);
        return "WL-" + day + "-" + String.format("%06d", SEQ.incrementAndGet() % 1_000_000);
    }

    public Map<String, Object> toView(VulnWhitelistRule r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("ruleNo", r.getRuleNo());
        m.put("title", r.getTitle());
        m.put("scopeType", r.getScopeType() != null ? r.getScopeType().name() : null);
        m.put("scopeProjectId", r.getScopeProjectId());
        m.put("scopeAppSystemId", r.getScopeAppSystemId());
        m.put("scopeAppSubsystemId", r.getScopeAppSubsystemId());
        m.put("scopeName", resolveScopeName(r));
        m.put("matchType", r.getMatchType());
        m.put("matchCve", r.getMatchCve());
        m.put("matchVendorVulnId", r.getMatchVendorVulnId());
        m.put("matchFingerprint", r.getMatchFingerprint());
        m.put("matchVulnType", r.getMatchVulnType());
        m.put("matchToolInstanceId", r.getMatchToolInstanceId());
        m.put("matchVulnerabilityId", r.getMatchVulnerabilityId());
        m.put("matchVuln", resolveMatchVulnSummary(r));
        m.put("expiresAt", r.getExpiresAt());
        m.put("reason", r.getReason());
        m.put("attachmentCount", r.getAttachmentCount());
        m.put("attachments", attachmentViews(r.getId()));
        m.put("status", r.getStatus());
        m.put("createdBy", r.getCreatedBy());
        m.put("createdAt", r.getCreatedAt());
        m.put("revokedAt", r.getRevokedAt());
        return m;
    }

    private String resolveScopeName(VulnWhitelistRule r) {
        if (r.getScopeType() == null) {
            return null;
        }
        return switch (r.getScopeType()) {
            case PROJECT -> {
                if (r.getScopeProjectId() == null) {
                    yield null;
                }
                yield projectAssetRepository.findById(r.getScopeProjectId())
                        .map(ProjectAsset::getName)
                        .orElse("#" + r.getScopeProjectId());
            }
            case APP_SYSTEM -> {
                if (r.getScopeAppSystemId() == null) {
                    yield null;
                }
                yield appSystemRepository.findById(r.getScopeAppSystemId())
                        .map(AppSystem::getName)
                        .orElse("#" + r.getScopeAppSystemId());
            }
            case APP_SUBSYSTEM -> {
                if (r.getScopeAppSubsystemId() == null) {
                    yield null;
                }
                yield appSubsystemRepository.findById(r.getScopeAppSubsystemId())
                        .map(AppSubsystem::getName)
                        .orElse("#" + r.getScopeAppSubsystemId());
            }
        };
    }

    private Map<String, Object> resolveMatchVulnSummary(VulnWhitelistRule r) {
        if (!"SINGLE_VULN".equalsIgnoreCase(r.getMatchType()) || r.getMatchVulnerabilityId() == null) {
            return null;
        }
        return vulnerabilityRepository.findById(r.getMatchVulnerabilityId())
                .map(this::toVulnSummary)
                .orElse(null);
    }

    private Map<String, Object> toVulnSummary(Vulnerability v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("title", v.getTitle());
        m.put("severityLevel", v.getSeverityLevel());
        m.put("dispositionStatus", v.getDispositionStatus());
        m.put("vendorVulnId", v.getVendorVulnId());
        m.put("cveId", v.getCveId());
        m.put("location", v.getLocation());
        m.put("vulnType", v.getVulnType());
        m.put("appSystemId", v.getAppSystemId());
        m.put("appSubsystemId", v.getAppSubsystemId());
        return m;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    public List<Map<String, Object>> attachmentViews(Long ruleId) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (VulnWhitelistAttachment a : attachmentRepository.findByWhitelistRuleIdOrderByIdAsc(ruleId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", a.getId());
            row.put("fileName", a.getFileName());
            row.put("fileSize", a.getFileSize());
            row.put("uploadedBy", a.getUploadedBy());
            row.put("uploadedAt", a.getUploadedAt());
            rows.add(row);
        }
        return rows;
    }

    @Transactional
    public Map<String, Object> uploadAttachment(Long ruleId, MultipartFile file, SysUser user) {
        VulnWhitelistRule rule = get(ruleId);
        if (!"ACTIVE".equalsIgnoreCase(rule.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只有生效中的规则可以上传证明材料");
        }
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择文件");
        }
        if (file.getSize() > MAX_ATTACH_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单个证明材料不超过 20MB");
        }
        String original = file.getOriginalFilename() == null ? "file" : Path.of(file.getOriginalFilename()).getFileName().toString();
        String ext = "";
        int dot = original.lastIndexOf('.');
        if (dot >= 0 && dot < original.length() - 1) {
            ext = original.substring(dot + 1).toLowerCase(Locale.ROOT);
        }
        if (ext.isBlank() || !ATTACH_EXT.contains(ext)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的文件类型");
        }
        String stored = UUID.randomUUID().toString().replace("-", "") + "." + ext;
        try {
            storedFiles.putNew(attachKey(ruleId, stored), file.getBytes(), "对象存储不通，证明材料没有传上。");
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "保存证明材料失败");
        }
        VulnWhitelistAttachment a = new VulnWhitelistAttachment();
        a.setWhitelistRuleId(ruleId);
        a.setFileName(original);
        a.setFileSize(file.getSize());
        a.setContentType(file.getContentType());
        a.setStorageKey(stored);
        a.setUploadedBy(user.getId());
        a.setUploadedAt(OffsetDateTime.now());
        attachmentRepository.save(a);
        refreshAttachmentCount(rule);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", a.getId());
        view.put("fileName", a.getFileName());
        view.put("fileSize", a.getFileSize());
        view.put("uploadedBy", a.getUploadedBy());
        view.put("uploadedAt", a.getUploadedAt());
        return view;
    }

    public VulnWhitelistAttachment requireAttachment(Long ruleId, Long attachmentId) {
        VulnWhitelistAttachment a = attachmentRepository.findById(attachmentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "证明材料不存在"));
        if (!ruleId.equals(a.getWhitelistRuleId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "证明材料不存在");
        }
        return a;
    }

    public byte[] readAttachment(Long ruleId, Long attachmentId) {
        VulnWhitelistAttachment a = requireAttachment(ruleId, attachmentId);
        return storedFiles.read(attachKey(ruleId, a.getStorageKey()), "证明材料文件缺失");
    }

    @Transactional
    public void deleteAttachment(Long ruleId, Long attachmentId, SysUser user, boolean manage) {
        VulnWhitelistRule rule = get(ruleId);
        if (!"ACTIVE".equalsIgnoreCase(rule.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只有生效中的规则可以删除证明材料");
        }
        VulnWhitelistAttachment a = requireAttachment(ruleId, attachmentId);
        // 维护加白可删任意材料；详情里加白只删自己刚传的。
        if (!manage && !Objects.equals(a.getUploadedBy(), user.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "只能删除自己上传的证明材料");
        }
        storedFiles.delete(attachKey(ruleId, a.getStorageKey()));
        attachmentRepository.delete(a);
        refreshAttachmentCount(rule);
    }

    private void refreshAttachmentCount(VulnWhitelistRule rule) {
        rule.setAttachmentCount((int) attachmentRepository.countByWhitelistRuleId(rule.getId()));
        ruleRepository.save(rule);
    }

    private static String attachKey(Long ruleId, String storageKey) {
        return "whitelist-attachments/" + ruleId + "/" + storageKey;
    }
}
