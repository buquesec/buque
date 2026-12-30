package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "regulatory_vuln")
public class RegulatoryVuln {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "reg_no", nullable = false, length = 64)
    private String regNo;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(name = "cve_id", length = 64)
    private String cveId;

    @Column(name = "cnvd_id", length = 64)
    private String cnvdId;

    @Column(name = "cnnvd_id", length = 64)
    private String cnnvdId;

    @Column(name = "vendor_vuln_id", length = 128)
    private String vendorVulnId;

    @Column(nullable = false, length = 64)
    private String agency;

    @Column(name = "source_type", nullable = false, length = 64)
    private String sourceType;

    @Column(name = "doc_no", length = 256)
    private String docNo;

    @Column(name = "notice_name", length = 512)
    private String noticeName;

    @Column(name = "issued_at")
    private LocalDate issuedAt;

    @Column(length = 16)
    private String severity;

    @Column(name = "vuln_type", length = 128)
    private String vulnType;

    @Column(name = "affected_component", length = 512)
    private String affectedComponent;

    @Column(name = "affected_version_range", length = 256)
    private String affectedVersionRange;

    @Column(name = "investigate_deadline")
    private LocalDate investigateDeadline;

    @Column(name = "fix_deadline")
    private LocalDate fixDeadline;

    @Column(name = "apply_year")
    private Integer applyYear;

    @Column(name = "batch_label", length = 128)
    private String batchLabel;

    @Column(name = "investigate_scope", columnDefinition = "TEXT")
    private String investigateScope;

    @Column(name = "remediation_req", columnDefinition = "TEXT")
    private String remediationReq;

    @Column(name = "reference_url", columnDefinition = "TEXT")
    private String referenceUrl;

    /** ACTIVE / REVOKED / SUPERSEDED */
    @Column(nullable = false, length = 32)
    private String status = "ACTIVE";

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
