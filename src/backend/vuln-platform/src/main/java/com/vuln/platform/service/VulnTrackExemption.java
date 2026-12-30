package com.vuln.platform.service;

import com.vuln.platform.domain.Vulnerability;

import java.time.OffsetDateTime;

/**
 * Unified "待跟踪 / 待处置" predicate: PENDING and not track-exempted.
 */
public final class VulnTrackExemption {

    private VulnTrackExemption() {
    }

    public static boolean isWhitelistedEffective(Vulnerability v) {
        if (v == null || !v.isWhitelisted()) {
            return false;
        }
        OffsetDateTime exp = v.getWhitelistExpiresAt();
        return exp == null || exp.isAfter(OffsetDateTime.now());
    }

    public static boolean isTrackExempted(Vulnerability v) {
        if (v == null) {
            return false;
        }
        return v.isInBaseline() || isWhitelistedEffective(v);
    }

    /** Pending-track / 待处置：未处置且无基线/白名单豁免. */
    public static boolean isPendingTrack(Vulnerability v) {
        if (v == null || v.getDeletedAt() != null) {
            return false;
        }
        if (!"PENDING".equalsIgnoreCase(nullToEmpty(v.getDispositionStatus()))) {
            return false;
        }
        return !isTrackExempted(v);
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
