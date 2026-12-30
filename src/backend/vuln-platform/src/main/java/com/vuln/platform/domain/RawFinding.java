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
@Table(name = "raw_finding")
public class RawFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "tool_instance_id", nullable = false, length = 64)
    private String toolInstanceId;

    @Column(name = "external_id", nullable = false, length = 1024)
    private String externalId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> payload;

    @Column(name = "sync_job_id")
    private Long syncJobId;

    @Column(name = "scan_task_id")
    private Long scanTaskId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
