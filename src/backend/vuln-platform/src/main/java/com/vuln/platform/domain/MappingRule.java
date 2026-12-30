package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.util.Map;

@Getter
@Setter
@Entity
@Table(name = "mapping_rule")
public class MappingRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "profile_id", nullable = false)
    private Long profileId;

    @Column(name = "source_path", nullable = false)
    private String sourcePath;

    @Column(name = "target_field", nullable = false)
    private String targetField;

    @Column(length = 64)
    private String transform;

    /** VALUE_MAP / ARRAY_MAP 等转换参数：map、default、elementPath、keepUnmapped、caseInsensitive */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "transform_config")
    private Map<String, Object> transformConfig;

    @Column(name = "required_flag", nullable = false)
    private Boolean requiredFlag = false;

    @Column(name = "sort_order", nullable = false)
    private Integer sortOrder = 100;
}
