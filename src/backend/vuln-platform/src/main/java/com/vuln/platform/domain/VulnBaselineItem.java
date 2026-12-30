package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_baseline_item")
public class VulnBaselineItem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "baseline_id", nullable = false)
    private Long baselineId;

    @Column(name = "vulnerability_id", nullable = false)
    private Long vulnerabilityId;

    @Column(name = "plan_fix_at")
    private LocalDate planFixAt;

    @Column(name = "plan_note", columnDefinition = "TEXT")
    private String planNote;

    /** ACTIVE / REMOVED */
    @Column(name = "item_status", nullable = false, length = 32)
    private String itemStatus = "ACTIVE";

    @Column(name = "joined_at", nullable = false)
    private OffsetDateTime joinedAt;

    @Column(name = "removed_at")
    private OffsetDateTime removedAt;

    @Column(name = "updated_by")
    private Long updatedBy;
}
