package com.vuln.platform.util;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.web.dto.NormalizedFindingDto;

/**
 * 扫描发现匹配键。优先使用工具侧 externalId（含位置/实例差异），
 * 避免仅用第三方规则编号把不同位置合并成一条。
 */
public final class MatchKeyUtil {

    private MatchKeyUtil() {
    }

    public static String build(ScopeType scopeType, Long scopeId, NormalizedFindingDto finding) {
        String externalId = blankToNull(finding.getExternalId());
        if (externalId != null) {
            String tool = blankToNull(finding.getToolInstanceId());
            String version = blankToNull(finding.getAppSubsystemVersion());
            return "EXT:" + (tool == null ? "" : tool)
                    + ":" + externalId
                    + ":SUB" + (finding.getAppSubsystemId() == null ? "" : finding.getAppSubsystemId())
                    + ":VER" + (version == null ? "" : version);
        }
        // 无外部 ID 时退化为「位置 + 规则」，仍尽量区分不同位置
        String vendorId = blankToNull(finding.getVendorVulnId());
        String location = blankToNull(finding.getLocation());
        if (vendorId != null || location != null) {
            String prefix = switch (scopeType) {
                case APP_SUBSYSTEM -> "SUB" + scopeId;
                case APP_SYSTEM -> "SYS" + scopeId;
                case PROJECT -> "PJT" + scopeId;
            };
            return prefix + ":" + nullSafe(vendorId) + "@" + nullSafe(location);
        }
        String fp = blankToNull(finding.getFingerprint());
        if (fp != null) {
            return "FP:" + fp;
        }
        return "LOC:" + nullSafe(finding.getVulnType()) + ":" + nullSafe(finding.getLocation());
    }

    private static String blankToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private static String nullSafe(String value) {
        return value == null ? "" : value;
    }
}
