package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "app_subsystem")
public class AppSubsystem {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String code;

    @Column(nullable = false)
    private String name;

    @Column(name = "app_system_id", nullable = false)
    private Long appSystemId;

    @Column(name = "subsystem_type")
    private String subsystemType;

    private String status;

    @Column(name = "biz_dept_id")
    private Long bizDeptId;

    @Column(name = "dev_dept_id")
    private Long devDeptId;

    @Column(name = "owner_user_id")
    private Long ownerUserId;

    @Column(name = "alias_names", length = 512)
    private String aliasNames;

    /** 空表示跟随所属应用系统的互联网暴露。 */
    @Column(name = "internet_facing")
    private Boolean internetFacing;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
