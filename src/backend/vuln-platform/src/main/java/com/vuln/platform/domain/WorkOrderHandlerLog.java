package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "work_order_handler_log")
public class WorkOrderHandlerLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "work_order_id", nullable = false)
    private Long workOrderId;

    @Column(name = "event_type", nullable = false, length = 32)
    private String eventType;

    @Column(name = "actor_id")
    private Long actorId;

    @Column(name = "from_assignee_id")
    private Long fromAssigneeId;

    @Column(name = "to_assignee_id")
    private Long toAssigneeId;

    @Column(name = "from_stage", length = 64)
    private String fromStage;

    @Column(name = "to_stage", length = 64)
    private String toStage;

    @Column(columnDefinition = "TEXT")
    private String remark;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
