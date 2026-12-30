package com.vuln.platform.web.dto;

import com.vuln.platform.domain.IngestResult;
import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class IngestItemResultDto {

    private String rawFindingId;
    private IngestResult ingestResult;
    private Long vulnerabilityId;
    private String matchKey;
    private Long skipRuleId;
    private String reason;
}
