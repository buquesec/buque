package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_posture_snapshot",
        uniqueConstraints = @UniqueConstraint(name = "uq_vuln_posture_snapshot",
                columnNames = {"scope_key", "range_code", "project_id"}))
public class VulnPostureSnapshot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "scope_key", nullable = false, length = 80)
    private String scopeKey;

    @Column(name = "range_code", nullable = false, length = 8)
    private String rangeCode;

    /** 0 表示页面没有选项目。选了项目时是项目 id，和数据范围分开。 */
    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(nullable = false, columnDefinition = "text")
    private String payload;

    @Column(name = "computed_at", nullable = false)
    private OffsetDateTime computedAt;

    @Column(name = "plan_cron", nullable = false, length = 64)
    private String planCron;
}
