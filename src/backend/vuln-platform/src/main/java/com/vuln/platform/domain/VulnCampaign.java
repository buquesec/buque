package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_campaign")
public class VulnCampaign {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 256)
    private String name;

    /** CVE / CNVD / CNNVD / COMPONENT */
    @Column(name = "group_type", nullable = false, length = 32)
    private String groupType;

    @Column(name = "group_key", nullable = false, length = 512)
    private String groupKey;

    @Column(name = "component_name", length = 256)
    private String componentName;

    @Column(name = "fixed_version", length = 128)
    private String fixedVersion;

    @Column(nullable = false)
    private LocalDate deadline;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "include_whitelisted", nullable = false)
    private boolean includeWhitelisted;

    /** OPEN / CLOSED */
    @Column(nullable = false, length = 32)
    private String status = "OPEN";

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @Column(name = "closed_at")
    private OffsetDateTime closedAt;
}
