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
@Table(name = "vuln_profile_snapshot")
public class VulnProfileSnapshot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 32)
    private ScopeType scopeType;

    @Column(name = "scope_id", nullable = false)
    private Long scopeId;

    @Column(name = "total_count", nullable = false)
    private long totalCount;

    @Column(name = "pending_count", nullable = false)
    private long pendingCount;

    @Column(name = "critical_count", nullable = false)
    private long criticalCount;

    @Column(name = "high_count", nullable = false)
    private long highCount;

    @Column(name = "medium_count", nullable = false)
    private long mediumCount;

    @Column(name = "low_count", nullable = false)
    private long lowCount;

    @Column(name = "new_count_30d", nullable = false)
    private long newCount30d;

    @Column(name = "baseline_count", nullable = false)
    private long baselineCount;

    @Column(name = "whitelist_count", nullable = false)
    private long whitelistCount;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "share_json", columnDefinition = "jsonb", nullable = false)
    private List<Map<String, Object>> shareJson;

    @Column(name = "computed_at", nullable = false)
    private OffsetDateTime computedAt;
}
