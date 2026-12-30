package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "scan_finding")
public class ScanFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "scan_task_id", nullable = false)
    private Long scanTaskId;

    @Column(name = "sync_job_id")
    private Long syncJobId;

    @Column(name = "match_key", nullable = false, length = 1024)
    private String matchKey;

    @Column(name = "vendor_vuln_id", length = 128)
    private String vendorVulnId;

    @Column(name = "cve_id", length = 64)
    private String cveId;

    @Column(length = 1024)
    private String fingerprint;

    @Column(name = "app_system_id")
    private Long appSystemId;

    @Column(name = "app_subsystem_id")
    private Long appSubsystemId;

    @Enumerated(EnumType.STRING)
    @Column(name = "ingest_result", nullable = false, length = 32)
    private IngestResult ingestResult;

    @Column(name = "vulnerability_id")
    private Long vulnerabilityId;

    @Column(name = "raw_finding_id", length = 128)
    private String rawFindingId;

    private String title;

    @Column(name = "severity_level", length = 16)
    private String severityLevel;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
