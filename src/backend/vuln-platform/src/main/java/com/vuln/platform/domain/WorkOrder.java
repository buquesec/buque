package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "work_order")
public class WorkOrder {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "ticket_no", nullable = false, unique = true, length = 64)
    private String ticketNo;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(name = "vulnerability_id", nullable = false)
    private Long vulnerabilityId;

    @Column(name = "remediation_report_id")
    private Long remediationReportId;

    @Column(name = "workflow_id")
    private Long workflowId;

    @Column(name = "workflow_version_id")
    private Long workflowVersionId;

    @Column(name = "current_stage_code", nullable = false, length = 64)
    private String currentStageCode;

    @Column(name = "disposition_status", nullable = false, length = 32)
    private String dispositionStatus;

    @Column(name = "assignee_id")
    private Long assigneeId;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "launch_type", nullable = false, length = 32)
    private String launchType;

    @Column(name = "pending_approval_id")
    private Long pendingApprovalId;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @Column(name = "closed_at")
    private OffsetDateTime closedAt;

    /** 发起时固化的漏洞整改清单文件名（相对 storage/work-order-checklists） */
    @Column(name = "checklist_file_name", length = 255)
    private String checklistFileName;

    @Column(name = "checklist_generated_at")
    private OffsetDateTime checklistGeneratedAt;

    @Column(name = "split_from_work_order_id")
    private Long splitFromWorkOrderId;

    @Column(nullable = false)
    private boolean suspended = false;

    @Column(name = "suspend_remark", length = 1000)
    private String suspendRemark;

    @Column(name = "suspended_at")
    private OffsetDateTime suspendedAt;

    @Column(name = "suspended_by")
    private Long suspendedBy;

    /** DATE 或 TBD。 */
    @Column(name = "resume_plan", length = 16)
    private String resumePlan;

    @Column(name = "resume_due_on")
    private java.time.LocalDate resumeDueOn;

    @Column(name = "suspend_extended_days", nullable = false)
    private int suspendExtendedDays;
}
