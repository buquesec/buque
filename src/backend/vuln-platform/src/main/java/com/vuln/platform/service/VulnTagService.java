package com.vuln.platform.service;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnTag;
import com.vuln.platform.domain.VulnTagRel;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.VulnTagRelRepository;
import com.vuln.platform.repository.VulnTagRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class VulnTagService {

    private static final String[] COLORS = {
            "#1B3A5F", "#C45656", "#B88230", "#3A7D44", "#2F6F9F", "#6B4C9A", "#0F766E", "#9A3412"
    };

    private final VulnTagRepository tagRepository;
    private final VulnTagRelRepository relRepository;
    private final MenuPermissionService menuPermissionService;

    public List<VulnTag> list(boolean enabledOnly) {
        return enabledOnly
                ? tagRepository.findByEnabledTrueOrderBySortOrderAscNameAsc()
                : tagRepository.findAllByOrderBySortOrderAscNameAsc();
    }

    @Transactional
    public VulnTag create(String name, String color, SysUser actor, boolean fromCatalog) {
        if (fromCatalog) {
            menuPermissionService.requireAny(actor, "system.vuln-tags");
        } else {
            menuPermissionService.requireAny(actor, "vuln.list.edit", "vuln.detail.edit", "vuln.list.create");
        }
        String normalized = normalizeName(name);
        tagRepository.findByNameIgnoreCase(normalized).ifPresent(existing -> {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "标签已存在");
        });
        VulnTag tag = new VulnTag();
        tag.setName(normalized);
        tag.setColor(normalizeColor(color, normalized));
        tag.setEnabled(true);
        tag.setSortOrder(list(false).size());
        tag.setCreatedAt(OffsetDateTime.now());
        tag.setUpdatedAt(tag.getCreatedAt());
        return tagRepository.save(tag);
    }

    @Transactional
    public VulnTag update(Long id, String name, String color, Boolean enabled, SysUser actor) {
        menuPermissionService.requireAny(actor, "system.vuln-tags");
        VulnTag tag = require(id);
        if (name != null) {
            String normalized = normalizeName(name);
            tagRepository.findByNameIgnoreCase(normalized)
                    .filter(other -> !other.getId().equals(id))
                    .ifPresent(other -> {
                        throw new ResponseStatusException(HttpStatus.CONFLICT, "标签已存在");
                    });
            tag.setName(normalized);
        }
        if (color != null) {
            tag.setColor(normalizeColor(color, tag.getName()));
        }
        if (enabled != null) {
            tag.setEnabled(enabled);
        }
        tag.setUpdatedAt(OffsetDateTime.now());
        return tagRepository.save(tag);
    }

    @Transactional
    public void delete(Long id, SysUser actor) {
        menuPermissionService.requireAny(actor, "system.vuln-tags");
        require(id);
        if (relRepository.existsByTagId(id)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "仍有漏洞使用该标签，请先停用");
        }
        tagRepository.deleteById(id);
    }

    /** tagIds 为 null 时不改；空列表表示清空。停用标签如果本来就在这条漏洞上，可以保留。 */
    @Transactional
    public void replace(Long vulnId, List<Long> tagIds, SysUser actor) {
        if (tagIds == null) {
            return;
        }
        menuPermissionService.requireAny(actor, "vuln.list.edit", "vuln.detail.edit", "vuln.list.create");
        Set<Long> wanted = new LinkedHashSet<>();
        for (Long id : tagIds) {
            if (id != null) {
                wanted.add(id);
            }
        }
        Set<Long> current = new LinkedHashSet<>();
        for (VulnTagRel rel : relRepository.findByVulnId(vulnId)) {
            current.add(rel.getTagId());
        }
        for (Long id : wanted) {
            VulnTag tag = require(id);
            if (!tag.isEnabled() && !current.contains(id)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标签已停用：" + tag.getName());
            }
        }
        relRepository.deleteByVulnId(vulnId);
        OffsetDateTime now = OffsetDateTime.now();
        for (Long id : wanted) {
            VulnTagRel rel = new VulnTagRel();
            rel.setVulnId(vulnId);
            rel.setTagId(id);
            rel.setCreatedBy(actor == null ? null : actor.getId());
            rel.setCreatedAt(now);
            relRepository.save(rel);
        }
    }

    public void attach(Collection<Vulnerability> vulns) {
        if (vulns == null || vulns.isEmpty()) {
            return;
        }
        List<Long> ids = vulns.stream().map(Vulnerability::getId).filter(id -> id != null).toList();
        if (ids.isEmpty()) {
            return;
        }
        Map<Long, List<VulnTagRel>> byVuln = new LinkedHashMap<>();
        for (VulnTagRel rel : relRepository.findByVulnIdIn(ids)) {
            byVuln.computeIfAbsent(rel.getVulnId(), key -> new ArrayList<>()).add(rel);
        }
        Map<Long, VulnTag> tags = new LinkedHashMap<>();
        for (VulnTag tag : tagRepository.findAllById(byVuln.values().stream()
                .flatMap(List::stream).map(VulnTagRel::getTagId).distinct().toList())) {
            tags.put(tag.getId(), tag);
        }
        for (Vulnerability vuln : vulns) {
            List<Vulnerability.TagView> views = new ArrayList<>();
            for (VulnTagRel rel : byVuln.getOrDefault(vuln.getId(), List.of())) {
                VulnTag tag = tags.get(rel.getTagId());
                if (tag != null) {
                    views.add(new Vulnerability.TagView(tag.getId(), tag.getName(), tag.getColor()));
                }
            }
            views.sort(Comparator.comparing(Vulnerability.TagView::name));
            vuln.setTags(views);
        }
    }

    public String namesOf(Vulnerability vuln) {
        if (vuln == null || vuln.getTags() == null || vuln.getTags().isEmpty()) {
            return "";
        }
        return vuln.getTags().stream().map(Vulnerability.TagView::name).reduce((a, b) -> a + "、" + b).orElse("");
    }

    public Map<String, Object> toView(VulnTag tag) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", tag.getId());
        m.put("name", tag.getName());
        m.put("color", tag.getColor());
        m.put("enabled", tag.isEnabled());
        m.put("sortOrder", tag.getSortOrder());
        return m;
    }

    private VulnTag require(Long id) {
        return tagRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "标签不存在"));
    }

    private static String normalizeName(String name) {
        String text = name == null ? "" : name.trim();
        if (text.isEmpty() || text.length() > 32) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标签名称需为 1 到 32 个字");
        }
        return text;
    }

    private static String normalizeColor(String color, String name) {
        String text = color == null ? "" : color.trim();
        if (text.isEmpty()) {
            return COLORS[Math.floorMod(name.hashCode(), COLORS.length)];
        }
        if (!text.matches("(?i)#[0-9a-f]{6}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "颜色格式应为 #RRGGBB");
        }
        return text.toUpperCase();
    }
}
