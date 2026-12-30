package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "app_system")
public class AppSystem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String code;

    @Column(nullable = false)
    private String name;

    private String status;

    @Column(name = "system_type")
    private String systemType;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "dept_id")
    private Long deptId;

    @Column(name = "biz_dept_id")
    private Long bizDeptId;

    @Column(name = "dev_dept_id")
    private Long devDeptId;

    @Column(name = "owner_user_id")
    private Long ownerUserId;

    @Column(name = "cert_level")
    private String certLevel;

    @Column(name = "internet_facing")
    private Boolean internetFacing;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
