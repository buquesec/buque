package com.vuln.platform.service;

import com.vuln.platform.domain.RegulatoryVuln;
import com.vuln.platform.domain.RegulatoryVulnHit;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.RegulatoryVulnHitRepository;
import com.vuln.platform.repository.RegulatoryVulnRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class RegulatoryVulnService {

    private final RegulatoryVulnRepository regulatoryVulnRepository;
    private final RegulatoryVulnHitRepository hitRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final SysUserRepository sysUserRepository;
    private final RegulatoryMatchRuleService matchRuleService;

    public Page<RegulatoryVuln> search(
            String keyword,
            String agency,
            String sourceType,
            String severity,
            String status,
            Integer applyYear,
            String batchLabel,
            LocalDate issuedFrom,
            LocalDate issuedTo,
            Pageable pageable) {
        return regulatoryVulnRepository.search(
                blankToNull(keyword),
                blankToNull(agency),
                blankToNull(sourceType),
                blankToNull(severity),
                blankToNull(status),
                applyYear,
                blankToNull(batchLabel),
                issuedFrom != null,
                issuedFrom != null ? issuedFrom : LocalDate.EPOCH,
                issuedTo != null,
                issuedTo != null ? issuedTo : LocalDate.EPOCH,
                pageable);
    }

    public RegulatoryVuln get(Long id) {
        return regulatoryVulnRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "监管漏洞不存在"));
    }

    @Transactional
    public RegulatoryVuln create(Map<String, Object> body, SysUser actor) {
        RegulatoryVuln r = new RegulatoryVuln();
        applyFields(r, body, true);
        OffsetDateTime now = OffsetDateTime.now();
        r.setCreatedBy(actor != null ? actor.getId() : null);
        r.setCreatedAt(now);
        r.setUpdatedAt(now);
        RegulatoryVuln saved = regulatoryVulnRepository.save(r);
        matchHits(saved.getId());
        return saved;
    }

    @Transactional
    public RegulatoryVuln update(Long id, Map<String, Object> body, SysUser actor) {
        RegulatoryVuln r = get(id);
        applyFields(r, body, false);
        r.setUpdatedAt(OffsetDateTime.now());
        RegulatoryVuln saved = regulatoryVulnRepository.save(r);
        rematchHits(saved.getId());
        return saved;
    }

    @Transactional
    public void delete(Long id) {
        RegulatoryVuln r = get(id);
        List<RegulatoryVulnHit> hits = hitRepository.findByRegulatoryId(id);
        Set<Long> vulnIds = new LinkedHashSet<>();
        hits.forEach(h -> vulnIds.add(h.getVulnerabilityId()));
        hitRepository.deleteByRegulatoryId(id);
        regulatoryVulnRepository.delete(r);
        vulnIds.forEach(this::refreshVulnFlags);
    }

    public Page<RegulatoryVulnHit> listHits(Long regulatoryId, Pageable pageable) {
        get(regulatoryId);
        return hitRepository.findByRegulatoryIdOrderByIdDesc(regulatoryId, pageable);
    }

    public List<RegulatoryVulnHit> listHitsByVulnerability(Long vulnerabilityId) {
        return hitRepository.findByVulnerabilityId(vulnerabilityId);
    }

    @Transactional
    public Map<String, Object> matchHits(Long regulatoryId) {
        RegulatoryVuln r = get(regulatoryId);
        int added = 0;
        if ("ACTIVE".equals(r.getStatus())) {
            added = addAutoHits(r, null);
        }
        return Map.of("added", added, "hitCount", hitRepository.countByRegulatoryId(regulatoryId));
    }

    @Transactional
    public Map<String, Object> rematchHits(Long regulatoryId) {
        RegulatoryVuln r = get(regulatoryId);
        int removed = 0;
        for (RegulatoryVulnHit hit : hitRepository.findByRegulatoryId(regulatoryId)) {
            if ("MANUAL".equals(hit.getMatchType())) {
                continue;
            }
            Vulnerability v = loadVuln(hit.getVulnerabilityId());
            String matchType = resolveAutoMatchType(r, v);
            if (!"ACTIVE".equals(r.getStatus()) || matchType == null
                    || v == null || v.getDeletedAt() != null) {
                hitRepository.delete(hit);
                refreshVulnFlags(hit.getVulnerabilityId());
                removed++;
            } else if (!matchType.equals(hit.getMatchType())) {
                hit.setMatchType(matchType);
                hitRepository.save(hit);
            }
        }
        int added = 0;
        if ("ACTIVE".equals(r.getStatus())) {
            added = addAutoHits(r, null);
        }
        return Map.of(
                "added", added,
                "removed", removed,
                "hitCount", hitRepository.countByRegulatoryId(regulatoryId));
    }

    /** 规则变更后：对全部台账重匹配自动命中，手工关联保留。 */
    @Transactional
    public Map<String, Object> rematchAll() {
        int added = 0;
        int removed = 0;
        for (RegulatoryVuln r : regulatoryVulnRepository.findAll()) {
            Map<String, Object> one = rematchHits(r.getId());
            added += intOf(one.get("added"));
            removed += intOf(one.get("removed"));
        }
        return Map.of("added", added, "removed", removed);
    }

    /** 漏洞保存后增量匹配：仅新增 AUTO 命中，不删除已有（含手工）。 */
    @Transactional
    public int matchForVulnerability(Vulnerability vuln) {
        if (vuln == null || vuln.getId() == null || vuln.getDeletedAt() != null) {
            return 0;
        }
        int added = 0;
        Set<Long> seen = new LinkedHashSet<>();
        for (RegulatoryVuln catalog : findMatchingCatalogs(vuln)) {
            if (!seen.add(catalog.getId())) {
                continue;
            }
            String matchType = resolveAutoMatchType(catalog, vuln);
            if (matchType == null) {
                continue;
            }
            if (upsertAutoHit(catalog.getId(), vuln.getId(), matchType, null)) {
                added++;
            }
        }
        refreshVulnFlags(vuln.getId());
        return added;
    }

    @Transactional
    public RegulatoryVulnHit addManualHit(Long regulatoryId, Long vulnerabilityId, SysUser actor) {
        get(regulatoryId);
        Vulnerability v = vulnerabilityRepository.findById(vulnerabilityId)
                .filter(x -> x.getDeletedAt() == null)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "漏洞不存在"));
        RegulatoryVulnHit existing = hitRepository
                .findByRegulatoryIdAndVulnerabilityId(regulatoryId, vulnerabilityId)
                .orElse(null);
        if (existing != null) {
            if (!"MANUAL".equals(existing.getMatchType())) {
                existing.setMatchType("MANUAL");
                existing.setCreatedBy(actor != null ? actor.getId() : existing.getCreatedBy());
                existing = hitRepository.save(existing);
            }
            refreshVulnFlags(vulnerabilityId);
            return existing;
        }
        RegulatoryVulnHit hit = new RegulatoryVulnHit();
        hit.setRegulatoryId(regulatoryId);
        hit.setVulnerabilityId(vulnerabilityId);
        hit.setMatchType("MANUAL");
        hit.setCreatedBy(actor != null ? actor.getId() : null);
        hit.setCreatedAt(OffsetDateTime.now());
        RegulatoryVulnHit saved = hitRepository.save(hit);
        refreshVulnFlags(v.getId());
        return saved;
    }

    @Transactional
    public void removeHit(Long regulatoryId, Long vulnerabilityId) {
        RegulatoryVulnHit hit = hitRepository
                .findByRegulatoryIdAndVulnerabilityId(regulatoryId, vulnerabilityId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "关联不存在"));
        hitRepository.delete(hit);
        refreshVulnFlags(vulnerabilityId);
    }

    public Map<String, Object> toView(RegulatoryVuln r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("regNo", r.getRegNo());
        m.put("title", r.getTitle());
        m.put("cveId", r.getCveId());
        m.put("cnvdId", r.getCnvdId());
        m.put("cnnvdId", r.getCnnvdId());
        m.put("vendorVulnId", r.getVendorVulnId());
        m.put("agency", r.getAgency());
        m.put("agencyLabel", RegulatoryCatalog.agencyLabel(r.getAgency()));
        m.put("sourceType", r.getSourceType());
        m.put("sourceTypeLabel", RegulatoryCatalog.sourceLabel(r.getSourceType()));
        m.put("docNo", r.getDocNo());
        m.put("noticeName", r.getNoticeName());
        m.put("issuedAt", r.getIssuedAt());
        m.put("severity", r.getSeverity());
        m.put("severityLabel", RegulatoryCatalog.severityLabel(r.getSeverity()));
        m.put("vulnType", r.getVulnType());
        m.put("affectedComponent", r.getAffectedComponent());
        m.put("affectedVersionRange", r.getAffectedVersionRange());
        m.put("investigateDeadline", r.getInvestigateDeadline());
        m.put("fixDeadline", r.getFixDeadline());
        m.put("applyYear", r.getApplyYear());
        m.put("batchLabel", r.getBatchLabel());
        m.put("investigateScope", r.getInvestigateScope());
        m.put("remediationReq", r.getRemediationReq());
        m.put("referenceUrl", r.getReferenceUrl());
        m.put("status", r.getStatus());
        m.put("statusLabel", RegulatoryCatalog.statusLabel(r.getStatus()));
        m.put("createdBy", r.getCreatedBy());
        m.put("createdByName", resolveUserName(r.getCreatedBy()));
        m.put("createdAt", r.getCreatedAt());
        m.put("updatedAt", r.getUpdatedAt());
        m.put("hitCount", r.getId() == null ? 0 : hitRepository.countByRegulatoryId(r.getId()));
        return m;
    }

    public Map<String, Object> toHitView(RegulatoryVulnHit hit) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", hit.getId());
        m.put("regulatoryId", hit.getRegulatoryId());
        m.put("vulnerabilityId", hit.getVulnerabilityId());
        m.put("matchType", hit.getMatchType());
        m.put("matchTypeLabel", RegulatoryCatalog.matchLabel(hit.getMatchType()));
        m.put("createdBy", hit.getCreatedBy());
        m.put("createdByName", resolveUserName(hit.getCreatedBy()));
        m.put("createdAt", hit.getCreatedAt());
        regulatoryVulnRepository.findById(hit.getRegulatoryId()).ifPresent(r -> {
            m.put("regNo", r.getRegNo());
            m.put("title", r.getTitle());
            m.put("agency", r.getAgency());
            m.put("agencyLabel", RegulatoryCatalog.agencyLabel(r.getAgency()));
            m.put("sourceType", r.getSourceType());
            m.put("sourceTypeLabel", RegulatoryCatalog.sourceLabel(r.getSourceType()));
            m.put("docNo", r.getDocNo());
            m.put("noticeName", r.getNoticeName());
            m.put("issuedAt", r.getIssuedAt());
            m.put("investigateDeadline", r.getInvestigateDeadline());
            m.put("fixDeadline", r.getFixDeadline());
            m.put("severity", r.getSeverity());
            m.put("severityLabel", RegulatoryCatalog.severityLabel(r.getSeverity()));
            m.put("status", r.getStatus());
            m.put("statusLabel", RegulatoryCatalog.statusLabel(r.getStatus()));
        });
        vulnerabilityRepository.findById(hit.getVulnerabilityId()).ifPresent(v -> {
            m.put("vulnTitle", v.getTitle());
            m.put("vulnSeverity", v.getSeverityLevel());
            m.put("dispositionStatus", v.getDispositionStatus());
            m.put("cveId", v.getCveId());
            m.put("vendorVulnId", v.getVendorVulnId());
            m.put("location", v.getLocation());
            m.put("deleted", v.getDeletedAt() != null);
        });
        return m;
    }

    private void applyFields(RegulatoryVuln r, Map<String, Object> body, boolean creating) {
        String regNo = str(body.get("regNo"));
        String title = str(body.get("title"));
        String agency = upper(str(body.get("agency")));
        String sourceType = upper(str(body.get("sourceType")));
        if (creating) {
            requireText(regNo, "监管编号");
            requireText(title, "标题");
            requireEnum(agency, RegulatoryCatalog.AGENCIES, "监管机构");
            requireEnum(sourceType, RegulatoryCatalog.SOURCE_TYPES, "监管来源类型");
        }
        if (regNo != null) {
            String normalized = regNo.trim();
            regulatoryVulnRepository.findByRegNoIgnoreCase(normalized).ifPresent(exist -> {
                if (r.getId() == null || !exist.getId().equals(r.getId())) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "监管编号已存在");
                }
            });
            r.setRegNo(normalized);
        }
        if (title != null) {
            requireText(title, "标题");
            r.setTitle(title.trim());
        }
        if (agency != null) {
            requireEnum(agency, RegulatoryCatalog.AGENCIES, "监管机构");
            r.setAgency(agency);
        }
        if (sourceType != null) {
            requireEnum(sourceType, RegulatoryCatalog.SOURCE_TYPES, "监管来源类型");
            r.setSourceType(sourceType);
        }
        if (body.containsKey("cveId") || creating) {
            r.setCveId(normalizeCve(str(body.get("cveId"))));
        }
        if (body.containsKey("cnvdId") || creating) {
            r.setCnvdId(blankToNull(str(body.get("cnvdId"))));
        }
        if (body.containsKey("cnnvdId") || creating) {
            r.setCnnvdId(blankToNull(str(body.get("cnnvdId"))));
        }
        if (body.containsKey("vendorVulnId") || creating) {
            r.setVendorVulnId(blankToNull(str(body.get("vendorVulnId"))));
        }
        if (body.containsKey("docNo") || creating) {
            r.setDocNo(blankToNull(str(body.get("docNo"))));
        }
        if (body.containsKey("noticeName") || creating) {
            r.setNoticeName(blankToNull(str(body.get("noticeName"))));
        }
        if (body.containsKey("issuedAt") || creating) {
            r.setIssuedAt(parseDate(body.get("issuedAt"), "issuedAt"));
        }
        if (body.containsKey("severity") || creating) {
            String sev = upper(str(body.get("severity")));
            if (sev != null) {
                requireEnum(sev, RegulatoryCatalog.SEVERITIES, "监管口径等级");
            }
            r.setSeverity(sev);
        }
        if (body.containsKey("vulnType") || creating) {
            r.setVulnType(blankToNull(str(body.get("vulnType"))));
        }
        if (body.containsKey("affectedComponent") || creating) {
            r.setAffectedComponent(blankToNull(str(body.get("affectedComponent"))));
        }
        if (body.containsKey("affectedVersionRange") || creating) {
            r.setAffectedVersionRange(blankToNull(str(body.get("affectedVersionRange"))));
        }
        if (body.containsKey("investigateDeadline") || creating) {
            r.setInvestigateDeadline(parseDate(body.get("investigateDeadline"), "investigateDeadline"));
        }
        if (body.containsKey("fixDeadline") || creating) {
            r.setFixDeadline(parseDate(body.get("fixDeadline"), "fixDeadline"));
        }
        if (body.containsKey("applyYear") || creating) {
            r.setApplyYear(intVal(body.get("applyYear")));
        }
        if (body.containsKey("batchLabel") || creating) {
            r.setBatchLabel(blankToNull(str(body.get("batchLabel"))));
        }
        if (body.containsKey("investigateScope") || creating) {
            r.setInvestigateScope(blankToNull(str(body.get("investigateScope"))));
        }
        if (body.containsKey("remediationReq") || creating) {
            r.setRemediationReq(blankToNull(str(body.get("remediationReq"))));
        }
        if (body.containsKey("referenceUrl") || creating) {
            r.setReferenceUrl(blankToNull(str(body.get("referenceUrl"))));
        }
        if (body.containsKey("status") || creating) {
            String status = upper(str(body.get("status")));
            if (status == null) {
                status = "ACTIVE";
            } else {
                requireEnum(status, RegulatoryCatalog.STATUSES, "台账状态");
            }
            r.setStatus(status);
        }
    }

    private int addAutoHits(RegulatoryVuln r, SysUser actor) {
        int added = 0;
        Set<Long> seen = new LinkedHashSet<>();
        for (Vulnerability v : findMatchingVulns(r)) {
            if (v.getDeletedAt() != null || !seen.add(v.getId())) {
                continue;
            }
            String matchType = resolveAutoMatchType(r, v);
            if (matchType == null) {
                continue;
            }
            if (upsertAutoHit(r.getId(), v.getId(), matchType, actor)) {
                added++;
            }
            refreshVulnFlags(v.getId());
        }
        return added;
    }

    private boolean upsertAutoHit(Long regulatoryId, Long vulnerabilityId, String matchType, SysUser actor) {
        RegulatoryVulnHit existing = hitRepository
                .findByRegulatoryIdAndVulnerabilityId(regulatoryId, vulnerabilityId)
                .orElse(null);
        if (existing != null) {
            return false;
        }
        RegulatoryVulnHit hit = new RegulatoryVulnHit();
        hit.setRegulatoryId(regulatoryId);
        hit.setVulnerabilityId(vulnerabilityId);
        hit.setMatchType(matchType);
        hit.setCreatedBy(actor != null ? actor.getId() : null);
        hit.setCreatedAt(OffsetDateTime.now());
        hitRepository.save(hit);
        return true;
    }

    private List<Vulnerability> findMatchingVulns(RegulatoryVuln r) {
        LinkedHashSet<Vulnerability> out = new LinkedHashSet<>();
        List<String> fields = autoMatchFields();
        for (String field : fields) {
            switch (field) {
                case "cve_id" -> {
                    if (notBlank(r.getCveId())) {
                        out.addAll(vulnerabilityRepository.findByCveIdIgnoreCaseAndDeletedAtIsNull(r.getCveId()));
                    }
                }
                case "vendor_vuln_id" -> addVulnsByVendorKeys(out, r);
                case "cnvd_id" -> {
                    if (notBlank(r.getCnvdId())) {
                        out.addAll(vulnerabilityRepository.findByCnvdIdIgnoreCaseAndDeletedAtIsNull(r.getCnvdId()));
                    }
                }
                case "cnnvd_id" -> {
                    if (notBlank(r.getCnnvdId())) {
                        out.addAll(vulnerabilityRepository.findByCnnvdIdIgnoreCaseAndDeletedAtIsNull(r.getCnnvdId()));
                    }
                }
                case "affected_component", "affected_version_range" -> addComponentCandidates(out, r);
                default -> {
                }
            }
        }
        return List.copyOf(out);
    }

    private void addVulnsByVendorKeys(LinkedHashSet<Vulnerability> out, RegulatoryVuln r) {
        addVulnsByVendorId(out, r.getVendorVulnId());
        addVulnsByVendorId(out, r.getRegNo());
    }

    private void addVulnsByVendorId(LinkedHashSet<Vulnerability> out, String vendorId) {
        if (!notBlank(vendorId)) {
            return;
        }
        out.addAll(vulnerabilityRepository.findByVendorVulnIdIgnoreCaseAndDeletedAtIsNull(vendorId.trim()));
    }

    private void addCatalogsByVendorKey(LinkedHashSet<RegulatoryVuln> out, Vulnerability v) {
        if (!notBlank(v.getVendorVulnId())) {
            return;
        }
        String id = v.getVendorVulnId().trim();
        out.addAll(regulatoryVulnRepository.findByStatusAndVendorVulnIdIgnoreCase("ACTIVE", id));
        out.addAll(regulatoryVulnRepository.findByStatusAndRegNoIgnoreCase("ACTIVE", id));
    }

    private void addComponentCandidates(LinkedHashSet<Vulnerability> out, RegulatoryVuln r) {
        if (!notBlank(r.getAffectedComponent())) {
            return;
        }
        String name = r.getAffectedComponent().trim();
        out.addAll(vulnerabilityRepository.findByComponentNameIgnoreCaseAndDeletedAtIsNull(name));
        out.addAll(vulnerabilityRepository.findByAffectedComponentIgnoreCaseAndDeletedAtIsNull(name));
        String token = componentToken(name);
        if (token != null && !token.equalsIgnoreCase(name)) {
            out.addAll(vulnerabilityRepository.findByComponentNameIgnoreCaseAndDeletedAtIsNull(token));
            out.addAll(vulnerabilityRepository.findByAffectedComponentIgnoreCaseAndDeletedAtIsNull(token));
        }
    }

    private List<RegulatoryVuln> findMatchingCatalogs(Vulnerability v) {
        LinkedHashSet<RegulatoryVuln> out = new LinkedHashSet<>();
        List<String> fields = autoMatchFields();
        for (String field : fields) {
            switch (field) {
                case "cve_id" -> {
                    if (notBlank(v.getCveId())) {
                        out.addAll(regulatoryVulnRepository.findByStatusAndCveIdIgnoreCase("ACTIVE", v.getCveId().trim()));
                    }
                }
                case "vendor_vuln_id" -> addCatalogsByVendorKey(out, v);
                case "cnvd_id" -> {
                    if (notBlank(v.getCnvdId())) {
                        out.addAll(regulatoryVulnRepository.findByStatusAndCnvdIdIgnoreCase("ACTIVE", v.getCnvdId().trim()));
                    }
                }
                case "cnnvd_id" -> {
                    if (notBlank(v.getCnnvdId())) {
                        out.addAll(regulatoryVulnRepository.findByStatusAndCnnvdIdIgnoreCase(
                                "ACTIVE", v.getCnnvdId().trim()));
                    }
                }
                default -> {
                }
            }
        }
        if (fields.contains("affected_component") || fields.contains("affected_version_range")) {
            for (RegulatoryVuln catalog : regulatoryVulnRepository.findByStatus("ACTIVE")) {
                if (resolveAutoMatchType(catalog, v) != null) {
                    out.add(catalog);
                }
            }
        }
        return List.copyOf(out);
    }

    private String resolveAutoMatchType(RegulatoryVuln r, Vulnerability v) {
        if (r == null || v == null) {
            return null;
        }
        List<String> fields = autoMatchFields();
        boolean sawCompVer = false;
        for (String field : fields) {
            if ("affected_component".equals(field) || "affected_version_range".equals(field)) {
                if (sawCompVer) {
                    continue;
                }
                sawCompVer = true;
                boolean needComponent = fields.contains("affected_component");
                boolean needVersion = fields.contains("affected_version_range");
                boolean componentOk = !needComponent || componentMatches(r, v);
                boolean versionOk = !needVersion || versionMatches(r, v);
                if (componentOk && versionOk) {
                    String prefer = "affected_component";
                    if (!needComponent) {
                        prefer = "affected_version_range";
                    } else if (needVersion && fields.indexOf("affected_version_range") < fields.indexOf("affected_component")) {
                        prefer = "affected_version_range";
                    }
                    return RegulatoryMatchRuleService.matchTypeOf(prefer);
                }
                continue;
            }
            boolean hit = switch (field) {
                case "cve_id" -> idEquals(r.getCveId(), v.getCveId(), true);
                case "vendor_vuln_id" -> vendorIdMatches(r, v);
                case "cnvd_id" -> idEquals(r.getCnvdId(), v.getCnvdId(), false);
                case "cnnvd_id" -> idEquals(r.getCnnvdId(), v.getCnnvdId(), false);
                default -> false;
            };
            if (hit) {
                return RegulatoryMatchRuleService.matchTypeOf(field);
            }
        }
        return null;
    }

    /** 厂商编号优先；未填时用监管编号对齐扫描漏洞的第三方编号（如 xml:S2068）。 */
    private static boolean vendorIdMatches(RegulatoryVuln r, Vulnerability v) {
        return idEquals(r.getVendorVulnId(), v.getVendorVulnId(), false)
                || idEquals(r.getRegNo(), v.getVendorVulnId(), false);
    }

    private boolean componentMatches(RegulatoryVuln r, Vulnerability v) {
        String catalog = componentToken(r.getAffectedComponent());
        if (catalog == null) {
            return false;
        }
        String name = componentToken(v.getComponentName());
        String affected = componentToken(v.getAffectedComponent());
        return catalog.equalsIgnoreCase(name) || catalog.equalsIgnoreCase(affected)
                || containsToken(v.getComponentName(), catalog)
                || containsToken(v.getAffectedComponent(), catalog);
    }

    private boolean versionMatches(RegulatoryVuln r, Vulnerability v) {
        if (!notBlank(r.getAffectedVersionRange())) {
            return false;
        }
        if (notBlank(r.getAffectedComponent()) && !componentMatches(r, v)) {
            return false;
        }
        return VersionRangeMatcher.matches(
                r.getAffectedVersionRange(),
                v.getAffectedVersionRange(),
                v.getAppSubsystemVersion());
    }

    private static String componentToken(String raw) {
        String s = blankToNull(raw);
        if (s == null) {
            return null;
        }
        int colon = Math.max(s.lastIndexOf(':'), s.lastIndexOf('/'));
        if (colon >= 0 && colon < s.length() - 1) {
            s = s.substring(colon + 1).trim();
        }
        return s.isEmpty() ? null : s;
    }

    private static boolean containsToken(String raw, String token) {
        if (raw == null || token == null) {
            return false;
        }
        return raw.toLowerCase(Locale.ROOT).contains(token.toLowerCase(Locale.ROOT));
    }

    private List<String> autoMatchFields() {
        return matchRuleService.enabledFieldsOrEmpty();
    }

    private void refreshVulnFlags(Long vulnerabilityId) {
        Vulnerability v = vulnerabilityRepository.findById(vulnerabilityId).orElse(null);
        if (v == null) {
            return;
        }
        List<RegulatoryVulnHit> hits = hitRepository.findByVulnerabilityId(vulnerabilityId);
        if (hits.isEmpty()) {
            v.setRegulatory(false);
            v.setRegulatorySource(null);
            vulnerabilityRepository.save(v);
            return;
        }
        RegulatoryVuln primary = hits.stream()
                .map(h -> regulatoryVulnRepository.findById(h.getRegulatoryId()).orElse(null))
                .filter(x -> x != null)
                .min(Comparator
                        .comparing(RegulatoryVuln::getIssuedAt, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(RegulatoryVuln::getId, Comparator.reverseOrder()))
                .orElse(null);
        v.setRegulatory(true);
        v.setRegulatorySource(primary != null ? primary.getSourceType() : null);
        vulnerabilityRepository.save(v);
    }

    private Vulnerability loadVuln(Long id) {
        return vulnerabilityRepository.findById(id).orElse(null);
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

    private static boolean idEquals(String a, String b, boolean cve) {
        String left = cve ? normalizeCve(a) : blankToNull(a);
        String right = cve ? normalizeCve(b) : blankToNull(b);
        if (left == null || right == null) {
            return false;
        }
        return left.equalsIgnoreCase(right);
    }

    private static String normalizeCve(String raw) {
        String s = blankToNull(raw);
        return s == null ? null : s.toUpperCase(Locale.ROOT);
    }

    private static void requireText(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + "不能为空");
        }
    }

    private static void requireEnum(String value, Set<String> allowed, String label) {
        if (value == null || !allowed.contains(value)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + "无效");
        }
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static String blankToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static String upper(String s) {
        String t = blankToNull(s);
        return t == null ? null : t.toUpperCase(Locale.ROOT);
    }

    private static int intOf(Object o) {
        if (o instanceof Number n) {
            return n.intValue();
        }
        if (o == null) {
            return 0;
        }
        try {
            return Integer.parseInt(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Integer intVal(Object o) {
        if (o == null || "".equals(o)) {
            return null;
        }
        if (o instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "年份格式无效");
        }
    }

    private static LocalDate parseDate(Object o, String field) {
        if (o == null || "".equals(o)) {
            return null;
        }
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            return LocalDate.parse(s.length() > 10 ? s.substring(0, 10) : s);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " 日期无效");
        }
    }
}
