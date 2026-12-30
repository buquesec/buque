package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class ScanCompareResponseDto {

    private Long baseTaskId;
    private Long targetTaskId;
    private Long baseSyncJobId;
    private Long targetSyncJobId;
    private String view;
    private FindingDiffDto findingDiff;
    private VulnDiffDto vulnDiff;
    private ScanCompareStatsDto stats;
}
