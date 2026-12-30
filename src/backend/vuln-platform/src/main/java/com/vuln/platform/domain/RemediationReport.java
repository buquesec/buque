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
@Table(name = "remediation_report")
public class RemediationReport {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "report_no", nullable = false, unique = true, length = 64)
    private String reportNo;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(name = "app_system_id")
    private Long appSystemId;

    @Column(name = "app_subsystem_id", nullable = false)
    private Long appSubsystemId;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "launch_mode", nullable = false, length = 32)
    private String launchMode;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "filter_snapshot", columnDefinition = "jsonb")
    private Map<String, Object> filterSnapshot;

    @Column(name = "workflow_id")
    private Long workflowId;

    @Column(name = "workflow_version_id")
    private Long workflowVersionId;

    @Column(name = "total_count", nullable = false)
    private int totalCount;

    @Column(name = "success_count", nullable = false)
    private int successCount;

    @Column(name = "skipped_count", nullable = false)
    private int skippedCount;

    @Column(columnDefinition = "TEXT")
    private String remark;

    @Column(name = "assignee_id")
    private Long assigneeId;

    @Column(name = "work_order_id")
    private Long workOrderId;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @Column(name = "closed_at")
    private OffsetDateTime closedAt;
}
