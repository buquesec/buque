package com.vuln.platform.web.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class VulnDispositionRequest {
    /**
     * Target disposition status. Special values:
     * FALSE_POSITIVE / ACCEPTED → close + set corresponding mark.
     */
    @NotBlank
    private String dispositionStatus;

    /** Optional remark shown in disposition history. */
    private String remark;

    /** Explicit mark false-positive while closing (also implied by dispositionStatus=FALSE_POSITIVE). */
    private Boolean markFalsePositive;

    /** Explicit mark risk-accepted while closing (also implied by dispositionStatus=ACCEPTED). */
    private Boolean markRiskAccepted;

    private Boolean forceClose;
}
