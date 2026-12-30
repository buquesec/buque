package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.List;

@Getter
@Setter
@Entity
@Table(name = "vuln_field_def")
public class VulnFieldDef {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "field_key", nullable = false, length = 64, unique = true)
    private String fieldKey;

    @Column(nullable = false, length = 128)
    private String label;

    @Column(name = "field_type", nullable = false, length = 32)
    private String fieldType;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private List<String> options;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "applies_to", nullable = false, columnDefinition = "jsonb")
    private List<String> appliesTo;

    @Column(nullable = false)
    private boolean required;

    @Column(name = "list_visible", nullable = false)
    private boolean listVisible;

    @Column(nullable = false)
    private boolean filterable;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(nullable = false)
    private boolean builtin;

    @Column(name = "sort_order", nullable = false)
    private int sortOrder = 100;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
