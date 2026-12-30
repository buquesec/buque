package com.vuln.platform.web.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class VulnCreateRequest {
    @NotBlank
    private String title;
    @NotBlank
    private String severityLevel;
    private String vendorVulnId;
    private String cveId;
    private String vulnType;
    private String location;
    private Long projectAssetId;
    private Long appSystemId;
    private Long appSubsystemId;
    /** Optional; defaults to 渗透测试 (PENTEST). */
    private Long sourceTypeId;
    private String description;
    private String impact;
    private String remediation;
    private String evidence;
    private String referencesText;
    private String cweId;
    private java.math.BigDecimal cvssScore;
    private String cvssVector;
    private String affectedComponent;
    private String protocol;
    private String requestMethod;
    private Integer port;

    private String ghsaId;
    private String osvId;
    private java.time.OffsetDateTime publishedAt;
    /** PUBLIC | FIXED | HAS_POC | IN_THE_WILD */
    private String vulnIntelStatus;
    private String componentName;
    private String affectedVersionRange;
    private String fixedVersion;
    private String cpe;
    /** DIRECT | TRANSITIVE */
    private String dependencyScope;
    /** N | A | L | P */
    private String attackVector;
    /** 扩展字段，写入 custom_fields（须为字段目录中的 key） */
    private java.util.Map<String, Object> customFields;
}
