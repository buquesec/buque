package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

@Getter
@Builder
public class SecurityProfileTrendsDto {

    private String granularity;
    private List<String> labels;
    private List<Integer> newVuln;
    private List<Integer> total;
    private List<Integer> pending;
    private List<Integer> baseline;
    private String rangeHint;
}
