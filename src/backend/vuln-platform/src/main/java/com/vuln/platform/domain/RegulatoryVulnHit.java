package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "regulatory_vuln_hit")
public class RegulatoryVulnHit {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "regulatory_id", nullable = false)
    private Long regulatoryId;

    @Column(name = "vulnerability_id", nullable = false)
    private Long vulnerabilityId;

    /** CVE / VENDOR / CNVD / CNNVD / MANUAL */
    @Column(name = "match_type", nullable = false, length = 32)
    private String matchType;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
