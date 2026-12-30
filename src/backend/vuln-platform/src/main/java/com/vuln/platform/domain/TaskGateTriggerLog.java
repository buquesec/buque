package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "task_gate_trigger_log")
public class TaskGateTriggerLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "policy_id", nullable = false)
    private Long policyId;

    @Column(name = "scan_task_id")
    private Long scanTaskId;

    @Column(name = "sync_job_id")
    private Long syncJobId;

    @Column(name = "task_name", length = 256)
    private String taskName;

    @Column(name = "triggered_at", nullable = false)
    private OffsetDateTime triggeredAt;

    @Column(nullable = false, length = 16)
    private String result = "FAIL";

    @Column(length = 2048)
    private String reason;

    @Column(name = "hit_count", nullable = false)
    private int hitCount;

    @Column(name = "count_scope", length = 32)
    private String countScope;
}
