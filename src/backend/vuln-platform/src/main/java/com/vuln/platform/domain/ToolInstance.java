package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.Map;

@Getter
@Setter
@Entity
@Table(name = "tool_instance")
public class ToolInstance {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String code;

    @Column(nullable = false)
    private String name;

    @Column(name = "tool_type_id", nullable = false)
    private Long toolTypeId;

    @Column(name = "base_url")
    private String baseUrl;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "auth_config", columnDefinition = "jsonb")
    private Map<String, Object> authConfig;

    @Column(name = "cleansing_profile_id")
    private Long cleansingProfileId;

    @Column(nullable = false, length = 16)
    private String status = "ACTIVE";

    /** API_PULL / FILE_IMPORT / WEBHOOK / CICD */
    @Column(name = "integration_method", length = 32)
    private String integrationMethod = "API_PULL";

    /** 增量游标（如 Sonar updateDate） */
    @Column(name = "sync_cursor", length = 128)
    private String syncCursor;

    @Column(name = "last_synced_at")
    private OffsetDateTime lastSyncedAt;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
