package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
@Entity
@Table(name = "work_order_approval")
public class WorkOrderApproval {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "work_order_id", nullable = false)
    private Long workOrderId;

    @Column(name = "from_stage", nullable = false, length = 64)
    private String fromStage;

    @Column(name = "to_stage", nullable = false, length = 64)
    private String toStage;

    @Column(name = "transition_type", nullable = false, length = 32)
    private String transitionType;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "approval_mode", nullable = false, length = 16)
    private String approvalMode;

    @Column(columnDefinition = "TEXT")
    private String remark;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "approver_user_ids", columnDefinition = "jsonb", nullable = false)
    private List<Long> approverUserIds;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "approved_user_ids", columnDefinition = "jsonb", nullable = false)
    private List<Long> approvedUserIds;

    /** 本次审批临时加进来、必须同意的人。 */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "countersign_user_ids", columnDefinition = "jsonb", nullable = false)
    private List<Long> countersignUserIds = new ArrayList<>();

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "decided_by")
    private Long decidedBy;

    @Column(name = "decided_at")
    private OffsetDateTime decidedAt;

    @Column(name = "decision_remark", columnDefinition = "TEXT")
    private String decisionRemark;
}
