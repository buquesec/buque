package com.vuln.platform.web.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import lombok.Getter;
import lombok.Setter;

import java.util.List;

@Getter
@Setter
public class VulnBatchDispositionRequest {
    @NotEmpty
    private List<Long> ids;
    @NotBlank
    private String dispositionStatus;
}
