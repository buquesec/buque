package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

@Getter
@Builder
public class FindingDiffDto {

    private List<FindingDiffItemDto> newlyReported;
    private List<FindingDiffItemDto> reReported;
    private List<FindingDiffItemDto> notReportedAgain;
    private List<FindingDiffItemDto> updatedIngest;
}
