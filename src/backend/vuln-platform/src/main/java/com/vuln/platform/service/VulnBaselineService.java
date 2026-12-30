package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.*;

@Service
@RequiredArgsConstructor
public class VulnBaselineService {

    private final VulnBaselineRepository baselineRepository;
    private final VulnBaselineItemRepository itemRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final SysUserRepository sysUserRepository;

    public Page<VulnBaseline> search(String status, ScopeType scopeType, Long scopeId, String keyword, Pageable pageable) {
        return baselineRepository.search(
                blankToNull(status),
                scopeType,
                scopeId,
                blankToNull(keyword),
                pageable);
    }

    public VulnBaseline get(Long id) {
        return baselineRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "baseline not found"));
    }

    @Transactional
    public VulnBaseline create(String name, ScopeType scopeType, Long scopeId, String description,
                               Long sourceScanTaskId, SysUser actor) {
        if (name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "name required");
        }
        if (scopeType == null || scopeId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scope required");
        }
        if (scopeType == ScopeType.PROJECT) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "基线仅支持应用系统或系统模块");
        }
        OffsetDateTime now = OffsetDateTime.now();
        VulnBaseline b = new VulnBaseline();
        b.setName(name.trim());
        b.setScopeType(scopeType);
        b.setScopeId(scopeId);
        b.setStatus("ACTIVE");
        b.setDescription(description);
        b.setSourceScanTaskId(sourceScanTaskId);
        b.setCreatedBy(actor != null ? actor.getId() : null);
        b.setCreatedAt(now);
        b.setUpdatedAt(now);
        return baselineRepository.save(b);
    }

    @Transactional
    public VulnBaseline update(Long id, String name, String description, ScopeType scopeType, Long scopeId,
                               String status, SysUser actor) {
        VulnBaseline b = get(id);
        String prevStatus = b.getStatus();
        if (name != null && !name.isBlank()) {
            b.setName(name.trim());
        }
        if (description != null) {
            b.setDescription(description);
        }
        if (scopeType != null || scopeId != null) {
            ScopeType st = scopeType != null ? scopeType : b.getScopeType();
            Long sid = scopeId != null ? scopeId : b.getScopeId();
            if (st == ScopeType.PROJECT) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "基线仅支持应用系统或系统模块");
            }
            if (st == null || sid == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scope required");
            }
            b.setScopeType(st);
            b.setScopeId(sid);
        }
        if (status != null && !status.isBlank()) {
            String st = status.trim().toUpperCase(Locale.ROOT);
            if (!Set.of("ACTIVE", "DISABLED").contains(st)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid status");
            }
            b.setStatus(st);
        }
        b.setUpdatedAt(OffsetDateTime.now());
        b = baselineRepository.save(b);
        if (status != null && !status.isBlank() && !Objects.equals(prevStatus, b.getStatus())) {
            refreshMembersFlags(id);
        }
        return b;
    }

    private void refreshMembersFlags(Long baselineId) {
        List<VulnBaselineItem> items = itemRepository.findByBaselineIdAndItemStatus(baselineId, "ACTIVE");
        for (VulnBaselineItem item : items) {
            refreshInBaselineFlag(item.getVulnerabilityId());
        }
    }

    /** Hard-delete baseline and its items; refresh vuln in_baseline flags. */
    @Transactional
    public void delete(Long id) {
        VulnBaseline b = get(id);
        List<VulnBaselineItem> all = itemRepository.findByBaselineId(id);
        java.util.Set<Long> vulnIds = new java.util.HashSet<>();
        for (VulnBaselineItem item : all) {
            vulnIds.add(item.getVulnerabilityId());
        }
        itemRepository.deleteAll(all);
        baselineRepository.delete(b);
        for (Long vid : vulnIds) {
            refreshInBaselineFlag(vid);
        }
    }

    public Page<VulnBaselineItem> listItems(Long baselineId, Pageable pageable) {
        get(baselineId);
        return itemRepository.findByBaselineIdAndItemStatusOrderByIdDesc(baselineId, "ACTIVE", pageable);
    }

    @Transactional
    public VulnBaselineItem addItem(Long baselineId, Long vulnerabilityId, LocalDate planFixAt, String planNote,
                                    SysUser actor) {
        VulnBaseline b = get(baselineId);
        if (!"ACTIVE".equalsIgnoreCase(b.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "失效基线不可加入成员，请先改为生效中");
        }
        Vulnerability v = vulnerabilityRepository.findById(vulnerabilityId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "vulnerability not found"));
        if (v.getDeletedAt() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vulnerability deleted");
        }
        Optional<VulnBaselineItem> existing = itemRepository.findByBaselineIdAndVulnerabilityId(baselineId, vulnerabilityId);
        OffsetDateTime now = OffsetDateTime.now();
        VulnBaselineItem item;
        if (existing.isPresent()) {
            item = existing.get();
            item.setItemStatus("ACTIVE");
            item.setRemovedAt(null);
            item.setJoinedAt(now);
        } else {
            item = new VulnBaselineItem();
            item.setBaselineId(baselineId);
            item.setVulnerabilityId(vulnerabilityId);
            item.setJoinedAt(now);
            item.setItemStatus("ACTIVE");
        }
        item.setPlanFixAt(planFixAt);
        item.setPlanNote(planNote);
        item.setUpdatedBy(actor != null ? actor.getId() : null);
        item = itemRepository.save(item);
        v.setInBaseline(true);
        vulnerabilityRepository.save(v);
        return item;
    }

    @Transactional
    public Map<String, Object> addItemsBatch(Long baselineId, List<Long> vulnerabilityIds, LocalDate planFixAt,
                                             String planNote, SysUser actor) {
        int added = 0;
        int skipped = 0;
        for (Long vid : vulnerabilityIds) {
            if (vid == null) {
                skipped++;
                continue;
            }
            try {
                addItem(baselineId, vid, planFixAt, planNote, actor);
                added++;
            } catch (ResponseStatusException e) {
                skipped++;
            }
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("added", added);
        m.put("skipped", skipped);
        return m;
    }

    @Transactional
    public VulnBaselineItem updateItem(Long baselineId, Long vulnerabilityId, LocalDate planFixAt, String planNote,
                                       SysUser actor) {
        VulnBaselineItem item = itemRepository.findByBaselineIdAndVulnerabilityId(baselineId, vulnerabilityId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "baseline item not found"));
        if (!"ACTIVE".equalsIgnoreCase(item.getItemStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "item not active");
        }
        if (planFixAt != null) {
            item.setPlanFixAt(planFixAt);
        }
        if (planNote != null) {
            item.setPlanNote(planNote);
        }
        item.setUpdatedBy(actor != null ? actor.getId() : null);
        return itemRepository.save(item);
    }

    @Transactional
    public void removeItem(Long baselineId, Long vulnerabilityId, SysUser actor) {
        VulnBaselineItem item = itemRepository.findByBaselineIdAndVulnerabilityId(baselineId, vulnerabilityId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "baseline item not found"));
        item.setItemStatus("REMOVED");
        item.setRemovedAt(OffsetDateTime.now());
        item.setUpdatedBy(actor != null ? actor.getId() : null);
        itemRepository.save(item);
        refreshInBaselineFlag(vulnerabilityId);
    }

    /** Remove vuln from all ACTIVE baseline memberships (e.g. on risk acceptance). */
    @Transactional
    public void removeFromAllBaselines(Long vulnerabilityId, SysUser actor) {
        List<VulnBaselineItem> items = itemRepository.findActiveMemberships(vulnerabilityId);
        OffsetDateTime now = OffsetDateTime.now();
        for (VulnBaselineItem item : items) {
            item.setItemStatus("REMOVED");
            item.setRemovedAt(now);
            item.setUpdatedBy(actor != null ? actor.getId() : null);
            itemRepository.save(item);
        }
        refreshInBaselineFlag(vulnerabilityId);
    }

    @Transactional
    public void refreshInBaselineFlag(Long vulnerabilityId) {
        vulnerabilityRepository.findById(vulnerabilityId).ifPresent(v -> {
            long n = itemRepository.countActiveMembership(vulnerabilityId);
            v.setInBaseline(n > 0);
            vulnerabilityRepository.save(v);
        });
    }

    public Map<String, Object> toView(VulnBaseline b) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", b.getId());
        m.put("name", b.getName());
        m.put("scopeType", b.getScopeType() != null ? b.getScopeType().name() : null);
        m.put("scopeId", b.getScopeId());
        m.put("scopeName", resolveScopeName(b.getScopeType(), b.getScopeId()));
        m.put("status", b.getStatus());
        m.put("description", b.getDescription());
        m.put("sourceScanTaskId", b.getSourceScanTaskId());
        m.put("createdBy", b.getCreatedBy());
        m.put("createdByName", resolveUserName(b.getCreatedBy()));
        m.put("createdAt", b.getCreatedAt());
        m.put("updatedAt", b.getUpdatedAt());
        m.put("activeItemCount", itemRepository.findByBaselineIdAndItemStatus(b.getId(), "ACTIVE").size());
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

    private String resolveScopeName(ScopeType scopeType, Long scopeId) {
        if (scopeType == null || scopeId == null) {
            return null;
        }
        return switch (scopeType) {
            case APP_SYSTEM -> appSystemRepository.findById(scopeId).map(AppSystem::getName).orElse("#" + scopeId);
            case APP_SUBSYSTEM -> appSubsystemRepository.findById(scopeId).map(AppSubsystem::getName).orElse("#" + scopeId);
            case PROJECT -> "#" + scopeId;
        };
    }

    public Map<String, Object> toItemView(VulnBaselineItem item, Vulnerability v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", item.getId());
        m.put("baselineId", item.getBaselineId());
        m.put("vulnerabilityId", item.getVulnerabilityId());
        m.put("planFixAt", item.getPlanFixAt());
        m.put("planNote", item.getPlanNote());
        m.put("itemStatus", item.getItemStatus());
        m.put("joinedAt", item.getJoinedAt());
        if (v != null) {
            m.put("title", v.getTitle());
            m.put("severityLevel", v.getSeverityLevel());
            m.put("dispositionStatus", v.getDispositionStatus());
            m.put("vendorVulnId", v.getVendorVulnId());
            m.put("location", v.getLocation());
        }
        return m;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
