package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Entity
@Table(name = "vuln_campaign_item",
        uniqueConstraints = @UniqueConstraint(columnNames = {"campaign_id", "vulnerability_id"}))
public class VulnCampaignItem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "campaign_id", nullable = false)
    private Long campaignId;

    @Column(name = "vulnerability_id", nullable = false)
    private Long vulnerabilityId;

    @Column(name = "work_order_id")
    private Long workOrderId;

    @Column(name = "created_work_order", nullable = false)
    private boolean createdWorkOrder;
}
