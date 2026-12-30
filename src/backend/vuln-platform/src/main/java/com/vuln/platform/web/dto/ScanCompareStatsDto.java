package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class ScanCompareStatsDto {

    private int skippedExistingInTarget;
    private int baseFindingCount;
    private int targetFindingCount;
}
