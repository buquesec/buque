package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "tool_type")
public class ToolType {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String code;

    @Column(nullable = false)
    private String name;

    @Column(name = "adapter_code", nullable = false, length = 64)
    private String adapterCode;

    @Column(name = "source_type_id")
    private Long sourceTypeId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
