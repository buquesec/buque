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
@Table(name = "platform_update_pack")
public class PlatformUpdatePack {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 16)
    private String kind = "APP";

    @Column(name = "original_filename", nullable = false, length = 255)
    private String originalFilename;

    @Column(name = "to_version", nullable = false, length = 64)
    private String toVersion;

    @Column(name = "from_version_min", length = 64)
    private String fromVersionMin;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(length = 64)
    private String sha256;

    @Column(name = "size_bytes")
    private Long sizeBytes;

    @Column(name = "staging_relpath", length = 512)
    private String stagingRelpath;

    @Column(name = "jar_relpath", length = 512)
    private String jarRelpath;

    @Column(name = "frontend_relpath", length = 512)
    private String frontendRelpath;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> manifest;

    @Column(name = "verify_message", columnDefinition = "TEXT")
    private String verifyMessage;

    @Column(name = "apply_command", columnDefinition = "TEXT")
    private String applyCommand;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "uploaded_by")
    private Long uploadedBy;

    @Column(name = "applied_at")
    private OffsetDateTime appliedAt;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
