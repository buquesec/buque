package com.vuln.platform.service;

import com.vuln.platform.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Cache exact vulnerability count to avoid expensive COUNT on every list request.
 */
@Service
@RequiredArgsConstructor
public class VulnCountCache {

    private static final long TTL_MS = 60_000L;

    private final VulnerabilityRepository vulnerabilityRepository;
    private final AtomicLong cached = new AtomicLong(-1);
    private volatile long cachedAtMs;

    public long totalCount() {
        long now = System.currentTimeMillis();
        long value = cached.get();
        if (value >= 0 && now - cachedAtMs < TTL_MS) {
            return value;
        }
        synchronized (this) {
            now = System.currentTimeMillis();
            value = cached.get();
            if (value >= 0 && now - cachedAtMs < TTL_MS) {
                return value;
            }
            value = vulnerabilityRepository.count();
            cached.set(value);
            cachedAtMs = now;
            return value;
        }
    }

    public void invalidate() {
        cached.set(-1);
        cachedAtMs = 0;
    }
}
