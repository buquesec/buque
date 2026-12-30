package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "remediation_report_item")
public class RemediationReportItem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "report_id", nullable = false)
    private Long reportId;

    @Column(name = "vuln_id", nullable = false)
    private Long vulnId;

    @Column(name = "item_status", nullable = false, length = 32)
    private String itemStatus;

    @Column(name = "skip_reason", length = 512)
    private String skipReason;

    @Column(name = "work_order_id")
    private Long workOrderId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
