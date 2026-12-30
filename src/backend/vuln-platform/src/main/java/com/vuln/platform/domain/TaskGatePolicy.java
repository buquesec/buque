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
@Table(name = "task_gate_policy")
public class TaskGatePolicy {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 256)
    private String name;

    @Column(nullable = false)
    private boolean enabled = true;

    /** null = 全平台 */
    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", length = 32)
    private ScopeType scopeType;

    @Column(name = "scope_id")
    private Long scopeId;

    @Column(name = "repo_url", length = 1024)
    private String repoUrl;

    @Column(name = "repo_branch", length = 256)
    private String repoBranch;

    @Column(name = "effective_from")
    private OffsetDateTime effectiveFrom;

    @Column(name = "effective_to")
    private OffsetDateTime effectiveTo;

    /** PENDING / OPEN / THIS_JOB */
    @Column(name = "count_scope", nullable = false, length = 32)
    private String countScope = "THIS_JOB";

    @Column(name = "honor_baseline", nullable = false)
    private boolean honorBaseline = true;

    @Column(name = "honor_whitelist", nullable = false)
    private boolean honorWhitelist = true;

    /** OR：任一条件命中即不通过；AND：全部命中才不通过 */
    @Column(name = "fail_combine", nullable = false, length = 8)
    private String failCombine = "OR";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "fail_rules", nullable = false, columnDefinition = "jsonb")
    private List<Map<String, Object>> failRules;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
