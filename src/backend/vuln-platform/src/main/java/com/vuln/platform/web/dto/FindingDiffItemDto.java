package com.vuln.platform.web.dto;

import com.vuln.platform.domain.IngestResult;
import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class FindingDiffItemDto {

    private String matchKey;
    private String vendorVulnId;
    private String title;
    private String severityLevel;
    private IngestResult ingestResult;
    private Long vulnerabilityId;
    private String rawFindingId;
}
