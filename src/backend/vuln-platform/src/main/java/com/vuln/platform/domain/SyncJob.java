package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.List;

@Getter
@Setter
@Entity
@Table(name = "sync_job")
public class SyncJob {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "scan_task_id", nullable = false)
    private Long scanTaskId;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "inserted_count", nullable = false)
    private int insertedCount;

    @Column(name = "updated_count", nullable = false)
    private int updatedCount;

    @Column(name = "skipped_count", nullable = false)
    private int skippedCount;

    @Column(name = "rejected_count", nullable = false)
    private int rejectedCount;

    @Column(name = "auto_closed_count", nullable = false)
    private int autoClosedCount;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "finished_at")
    private OffsetDateTime finishedAt;

    @Column(name = "gate_result", length = 16)
    private String gateResult;

    @Column(name = "gate_policy_id")
    private Long gatePolicyId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "gate_policy_ids", columnDefinition = "jsonb")
    private List<Long> gatePolicyIds;

    @Column(name = "gate_reason", length = 2048)
    private String gateReason;

    @Column(name = "gate_hit_count")
    private Integer gateHitCount;

    @Column(name = "gate_evaluated_at")
    private OffsetDateTime gateEvaluatedAt;
}
