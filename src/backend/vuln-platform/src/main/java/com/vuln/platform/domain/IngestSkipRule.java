package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

@Getter
@Setter
@Entity
@Table(name = "ingest_skip_rule")
public class IngestSkipRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 128)
    private String name;

    @Column(nullable = false)
    private boolean enabled;

    @Column(nullable = false)
    private int priority;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "match_fields", nullable = false, columnDefinition = "jsonb")
    private List<String> matchFields;

    @Column(name = "match_mode", nullable = false, length = 8)
    private String matchMode;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 32)
    private ScopeType scopeType;

    @Column(name = "empty_field_policy", nullable = false, length = 32)
    private String emptyFieldPolicy;

    @Column(name = "on_match", nullable = false, length = 32)
    private String onMatch;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "apply_to", columnDefinition = "jsonb")
    private Map<String, Object> applyTo;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
