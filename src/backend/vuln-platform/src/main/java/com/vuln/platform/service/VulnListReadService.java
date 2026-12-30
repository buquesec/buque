package com.vuln.platform.service;

import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.domain.VulnListCount;
import com.vuln.platform.domain.VulnListPageStart;
import com.vuln.platform.repository.VulnListCountRepository;
import com.vuln.platform.repository.VulnListPageStartRepository;
import com.vuln.platform.service.DataScopeService.EffectiveScope;
import com.vuln.platform.service.VulnQueryService.Cond;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.UnexpectedRollbackException;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 当前页实时查。没筛选的总数读快照；有筛选时最多等 3 秒，数不完就只返回行。
 */
@Service
@RequiredArgsConstructor
public class VulnListReadService {

    private final VulnQueryService vulnQueryService;
    private final VulnListLabelService vulnListLabelService;
    private final VulnListCountRepository listCountRepository;
    private final VulnListPageStartRepository pageStartRepository;
    private final com.fasterxml.jackson.databind.ObjectMapper objectMapper;

    static final String PAGE_PREPARING = "这一页还在准备。先看第 1 页。";
    static final String PAGE_MISSING = "这一页没有取到。回到第 1 页，或过一会儿再翻。";

    @Transactional
    public Map<String, Object> page(EffectiveScope scope, String keyword, List<Cond> conditions, Pageable pageable) {
        boolean plain = (keyword == null || keyword.isBlank()) && (conditions == null || conditions.isEmpty());
        Long known = plain ? snapshotTotal(scope) : countFiltered(scope, keyword, conditions).orElse(null);
        PageSlice slice = loadContent(scope, keyword, conditions, pageable, known, plain);
        vulnListLabelService.attach(slice.rows);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("content", slice.rows);
        body.put("number", pageable.getPageNumber());
        body.put("size", pageable.getPageSize());
        if (slice.message != null) {
            body.put("pageMessage", slice.message);
        }
        if (known == null) {
            unknown(body);
        } else {
            body.put("totalKnown", true);
            body.put("totalElements", known);
            body.put("totalPages", pages(known, pageable.getPageSize()));
        }
        return body;
    }

    private PageSlice loadContent(EffectiveScope scope, String keyword, List<Cond> conditions,
                                  Pageable pageable, Long known, boolean plain) {
        long offset = pageable.getOffset();
        if (known != null && offset >= known) {
            return PageSlice.of(List.of());
        }
        if (plain && scope.all() && pageable.getPageNumber() > 0 && pageable.getPageSize() == 20
                && defaultUpdatedDesc(pageable)) {
            Optional<VulnListPageStart> anchor = pageStartRepository.findById(pageable.getPageNumber());
            if (anchor.isEmpty()) {
                return PageSlice.message(PAGE_PREPARING);
            }
            VulnListPageStart start = anchor.get();
            List<Vulnerability> rows = vulnQueryService.findFromAnchor(start.getUpdatedAt(), start.getVulnId(), 20);
            if (rows.isEmpty()) {
                return PageSlice.message(PAGE_MISSING);
            }
            return PageSlice.of(rows);
        }
        long[] fromEnd = known == null ? null : endWindow(known, offset, pageable.getPageSize(), defaultUpdatedDesc(pageable));
        if (fromEnd != null) {
            return PageSlice.of(vulnQueryService.findContentFromEnd(scope, keyword, conditions, fromEnd[0], (int) fromEnd[1]));
        }
        return PageSlice.of(vulnQueryService.findContent(scope, keyword, conditions, pageable));
    }

    private static final class PageSlice {
        private final List<Vulnerability> rows;
        private final String message;

        private PageSlice(List<Vulnerability> rows, String message) {
            this.rows = rows;
            this.message = message;
        }

        private static PageSlice of(List<Vulnerability> rows) {
            return new PageSlice(rows, null);
        }

        private static PageSlice message(String message) {
            return new PageSlice(List.of(), message);
        }
    }

    private Optional<Long> countFiltered(EffectiveScope scope, String keyword, List<Cond> conditions) {
        try {
            return vulnQueryService.countWithin(scope, keyword, conditions, 3);
        } catch (UnexpectedRollbackException ex) {
            return Optional.empty();
        }
    }

    /** 过半的页从末尾取。返回 [升序起点, 行数]；仍从开头取时返回 null。 */
    static long[] endWindow(long total, long offset, int size, boolean defaultUpdatedDesc) {
        if (!defaultUpdatedDesc || size <= 0 || offset < 0 || offset >= total || offset <= total / 2) {
            return null;
        }
        int limit = (int) Math.min(size, total - offset);
        return new long[] {total - offset - limit, limit};
    }

    private static boolean defaultUpdatedDesc(Pageable pageable) {
        List<Sort.Order> orders = pageable.getSort().toList();
        return orders.size() == 2
                && "updatedAt".equals(orders.get(0).getProperty()) && orders.get(0).isDescending()
                && "id".equals(orders.get(1).getProperty()) && orders.get(1).isDescending();
    }

    private Long snapshotTotal(EffectiveScope scope) {
        String scopeKey = StatsScopeKeys.key(scope);
        Optional<VulnListCount> row = listCountRepository.findById(scopeKey);
        if (row.isEmpty() || row.get().getTotalCount() < 0) {
            if (!"ALL".equals(scopeKey)) {
                remember(scopeKey, scope);
            }
            return null;
        }
        return row.get().getTotalCount();
    }

    private void remember(String scopeKey, EffectiveScope scope) {
        if (listCountRepository.existsById(scopeKey)) {
            return;
        }
        VulnListCount row = new VulnListCount();
        row.setScopeKey(scopeKey);
        row.setTotalCount(-1);
        row.setComputedAt(java.time.OffsetDateTime.now(StatsCron.ZONE));
        row.setPlanCron("");
        row.setScopeJson(StatsScopeKeys.json(objectMapper, StatsScopeKeys.filter(scope)));
        listCountRepository.save(row);
    }

    private static void unknown(Map<String, Object> body) {
        body.put("totalKnown", false);
        body.put("totalElements", 0L);
        body.put("totalPages", 0);
    }

    private static int pages(long total, int size) {
        if (size <= 0) {
            return 0;
        }
        return (int) ((total + size - 1) / size);
    }
}
