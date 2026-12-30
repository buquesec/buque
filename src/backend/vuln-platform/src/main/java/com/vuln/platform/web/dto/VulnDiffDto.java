package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

@Getter
@Builder
public class VulnDiffDto {

    private List<VulnDiffItemDto> added;
    private List<VulnDiffItemDto> fixed;
    private List<VulnDiffItemDto> open;
    private List<VulnDiffItemDto> regressed;
}
