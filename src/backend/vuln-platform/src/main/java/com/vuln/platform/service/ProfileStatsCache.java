package com.vuln.platform.service;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.web.dto.SecurityProfileOverviewDto;
import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Short-TTL in-process cache for security profile overview (no Redis required).
 */
@Component
public class ProfileStatsCache {

    private static final long TTL_MS = 120_000L;

    private record Entry(SecurityProfileOverviewDto dto, long cachedAtMs) {}

    private final ConcurrentHashMap<String, Entry> overviewCache = new ConcurrentHashMap<>();

    public SecurityProfileOverviewDto getOverview(ScopeType scopeType, Long scopeId) {
        Entry e = overviewCache.get(key(scopeType, scopeId));
        if (e == null) {
            return null;
        }
        if (System.currentTimeMillis() - e.cachedAtMs() > TTL_MS) {
            overviewCache.remove(key(scopeType, scopeId), e);
            return null;
        }
        return e.dto();
    }

    public void putOverview(ScopeType scopeType, Long scopeId, SecurityProfileOverviewDto dto) {
        overviewCache.put(key(scopeType, scopeId), new Entry(dto, System.currentTimeMillis()));
    }

    public void invalidate(ScopeType scopeType, Long scopeId) {
        overviewCache.remove(key(scopeType, scopeId));
    }

    public void invalidateAll() {
        overviewCache.clear();
    }

    private static String key(ScopeType scopeType, Long scopeId) {
        return scopeType.name() + ":" + scopeId;
    }
}
