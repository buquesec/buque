package com.vuln.platform.web.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import lombok.Getter;
import lombok.Setter;

import java.util.List;
import java.util.Map;

@Getter
@Setter
public class OpenBatchIngestRequest {

    private Map<String, Object> pipeline;

    /** SAST / SCA / IAST — informational */
    private String sourceType;

    @NotBlank
    private String toolInstanceCode;

    private String taskName;
    private Long defaultProjectAssetId;
    private Long defaultAppSystemId;
    private Long defaultAppSubsystemId;

    @NotEmpty
    @Valid
    private List<NormalizedFindingDto> items;
}
