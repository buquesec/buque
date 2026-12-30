package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

@Getter
@Builder
public class SecurityProfileOverviewDto {

    private String scopeType;
    private Long scopeId;
    private String title;
    private LocalDate from;
    private LocalDate to;
    private Map<String, Object> vulnStats;
    private Map<String, Object> scanStats;
    private List<Map<String, Object>> share;
    private Map<String, Object> assetSummary;
    private Map<String, Object> assetTree;
    private String baselineScanAt;
}
