package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

import java.util.List;
import java.util.Map;

@Getter
@Builder
public class SyncPreviewResponseDto {
    private int totalPulled;
    private int previewCount;
    private List<Map<String, Object>> samples;
}
