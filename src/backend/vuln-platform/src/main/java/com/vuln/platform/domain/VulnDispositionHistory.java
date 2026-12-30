package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_disposition_history")
public class VulnDispositionHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "vuln_id", nullable = false)
    private Long vulnId;

    @Column(name = "from_status", length = 32)
    private String fromStatus;

    @Column(name = "to_status", nullable = false, length = 32)
    private String toStatus;

    @Column(name = "action_code", nullable = false, length = 64)
    private String actionCode;

    @Column(name = "action_title", nullable = false, length = 128)
    private String actionTitle;

    @Column(columnDefinition = "TEXT")
    private String remark;

    @Column(name = "false_positive_mark", nullable = false)
    private boolean falsePositiveMark;

    @Column(name = "risk_accepted_mark", nullable = false)
    private boolean riskAcceptedMark;

    @Column(name = "workflow_id")
    private Long workflowId;

    @Column(name = "workflow_version_id")
    private Long workflowVersionId;

    @Column(name = "workflow_stage_code", length = 64)
    private String workflowStageCode;

    @Column(name = "operator_id")
    private Long operatorId;

    @Column(name = "operator_username", length = 64)
    private String operatorUsername;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
