package com.vuln.platform.web.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.Map;

@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NormalizedFindingDto {

    private String rawFindingId;

    @NotBlank
    private String title;

    @NotBlank
    private String severityLevel;

    private String vendorVulnId;
    private String cveId;
    private String fingerprint;
    private String vulnType;
    private String location;

    /** Platform vulnerability type code or name as configured. */
    private String sourceTypeCode;

    /** 来源代码仓库（由扫描任务快照带入） */
    private String sourceRepoUrl;
    private String sourceRepoBranch;

    @NotBlank
    private String toolInstanceId;

    @NotBlank
    private String externalId;

    private Long projectAssetId;
    private Long appSystemId;
    private Long appSubsystemId;
    private Long appSubsystemVersionId;
    private String appSubsystemVersion;

    private String description;
    private String impact;
    private String remediation;
    private String cweId;
    private BigDecimal cvssScore;
    private String cvssVector;

    private String ghsaId;
    private String osvId;
    private OffsetDateTime publishedAt;
    private String vulnIntelStatus;
    private String componentName;
    private String affectedVersionRange;
    private String fixedVersion;
    private String cpe;
    private String dependencyScope;
    private String attackVector;
    private String affectedComponent;

    /** Low-frequency / vendor-specific extras (purl, license, dependencyPath, …). */
    private Map<String, Object> customFields;
}
