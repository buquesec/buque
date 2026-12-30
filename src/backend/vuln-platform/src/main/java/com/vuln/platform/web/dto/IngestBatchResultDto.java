package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

@Getter
@Builder
public class IngestBatchResultDto {

    private Long syncJobId;
    private int inserted;
    private int updated;
    private int skipped;
    private int rejected;
    private int autoClosed;
    private String gateResult;
    private String gateReason;
    private List<IngestItemResultDto> items;
}
