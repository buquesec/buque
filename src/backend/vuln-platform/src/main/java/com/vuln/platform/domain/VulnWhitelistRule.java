package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_whitelist_rule")
public class VulnWhitelistRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "rule_no", nullable = false, length = 64)
    private String ruleNo;

    @Column(length = 256)
    private String title;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 32)
    private ScopeType scopeType;

    @Column(name = "scope_project_id")
    private Long scopeProjectId;

    @Column(name = "scope_app_system_id")
    private Long scopeAppSystemId;

    @Column(name = "scope_app_subsystem_id")
    private Long scopeAppSubsystemId;

    /**
     * SINGLE_VULN / CVE / VULN_TYPE / FINGERPRINT / CVE_AND_TYPE / VENDOR_VULN_ID
     */
    @Column(name = "match_type", nullable = false, length = 32)
    private String matchType;

    @Column(name = "match_cve", length = 64)
    private String matchCve;

    @Column(name = "match_vuln_type", length = 128)
    private String matchVulnType;

    @Column(name = "match_fingerprint", length = 256)
    private String matchFingerprint;

    @Column(name = "match_vendor_vuln_id", length = 128)
    private String matchVendorVulnId;

    @Column(name = "match_tool_instance_id", length = 64)
    private String matchToolInstanceId;

    @Column(name = "match_vulnerability_id")
    private Long matchVulnerabilityId;

    /** NULL = permanent */
    @Column(name = "expires_at")
    private OffsetDateTime expiresAt;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String reason;

    @Column(name = "attachment_count", nullable = false)
    private int attachmentCount;

    /** ACTIVE / EXPIRED / REVOKED */
    @Column(nullable = false, length = 32)
    private String status = "ACTIVE";

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "revoked_by")
    private Long revokedBy;

    @Column(name = "revoked_at")
    private OffsetDateTime revokedAt;
}
