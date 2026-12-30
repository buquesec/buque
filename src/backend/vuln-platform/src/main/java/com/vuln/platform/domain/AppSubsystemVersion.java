package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "app_subsystem_version")
public class AppSubsystemVersion {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "app_subsystem_id", nullable = false)
    private Long appSubsystemId;

    @Column(nullable = false, length = 64)
    private String version;

    @Column(length = 512)
    private String remark;

    @Column(name = "is_latest", nullable = false)
    private boolean latest;

    @Column(name = "released_at")
    private OffsetDateTime releasedAt;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
