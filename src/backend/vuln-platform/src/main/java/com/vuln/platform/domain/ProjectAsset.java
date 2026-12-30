package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "project_asset")
public class ProjectAsset {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String code;

    @Column(nullable = false)
    private String name;

    /** 项目类型（甲类/乙类），对应原型「项目类型」 */
    private String category;

    private String status;

    private String phase;

    @Column(name = "build_method")
    private String buildMethod;

    @Column(name = "start_date")
    private LocalDate startDate;

    @Column(name = "end_date")
    private LocalDate endDate;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "owner_dept_id")
    private Long ownerDeptId;

    @Column(name = "pm_user_id")
    private Long pmUserId;

    @Column(name = "tech_manager_user_id")
    private Long techManagerUserId;

    @Column(name = "biz_manager_user_id")
    private Long bizManagerUserId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
