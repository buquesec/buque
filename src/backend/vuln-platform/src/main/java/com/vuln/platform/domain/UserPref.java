package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.OffsetDateTime;
import java.util.Map;

@Getter
@Setter
@Entity
@Table(name = "user_pref")
@IdClass(UserPrefId.class)
public class UserPref {

    @Id
    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Id
    @Column(name = "pref_key", nullable = false, length = 64)
    private String prefKey;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "pref_value", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> prefValue;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
