package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.Map;

@Getter
@Setter
@Entity
@Table(name = "ingest_skip_log")
public class IngestSkipLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "sync_job_id", nullable = false)
    private Long syncJobId;

    @Column(name = "rule_id")
    private Long ruleId;

    @Column(name = "rule_name", length = 128)
    private String ruleName;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "match_snapshot", columnDefinition = "jsonb")
    private Map<String, Object> matchSnapshot;

    @Column(name = "existing_vuln_id")
    private Long existingVulnId;

    @Column(nullable = false, length = 128)
    private String reason;

    @Column(name = "raw_finding_id", length = 128)
    private String rawFindingId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
