package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "work_order_item")
public class WorkOrderItem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "work_order_id", nullable = false)
    private Long workOrderId;

    @Column(name = "vulnerability_id", nullable = false)
    private Long vulnerabilityId;

    @Column(nullable = false)
    private boolean active = true;

    /** FOLLOW / DEFER / CLOSE_NOW / FALSE_POSITIVE / ACCEPTED */
    @Column(nullable = false, length = 32)
    private String outcome = "FOLLOW";

    @Column(name = "split_to_work_order_id")
    private Long splitToWorkOrderId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
