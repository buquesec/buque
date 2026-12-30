package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "vuln_list_count")
public class VulnListCount {

    @Id
    @Column(name = "scope_key", length = 80)
    private String scopeKey;

    @Column(name = "total_count", nullable = false)
    private long totalCount;

    @Column(name = "computed_at", nullable = false)
    private OffsetDateTime computedAt;

    @Column(name = "plan_cron", nullable = false, length = 64)
    private String planCron;

    /** 非全局范围下轮重算时用。ALL 为空。 */
    @Column(name = "scope_json", columnDefinition = "text")
    private String scopeJson;
}
