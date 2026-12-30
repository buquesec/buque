package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class VulnDiffItemDto {

    private Long vulnerabilityId;
    private String title;
    private String severityLevel;
    private String dispositionStatus;
    private String vendorVulnId;
}
