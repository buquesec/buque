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
@Table(name = "stats_refresh_state")
public class StatsRefreshState {

    public static final String POSTURE = "POSTURE";
    public static final String LIST_COUNT = "LIST_COUNT";

    @Id
    @Column(name = "plan_code", length = 32)
    private String planCode;

    @Column(name = "last_success_at")
    private OffsetDateTime lastSuccessAt;

    @Column(name = "last_success_cron", length = 64)
    private String lastSuccessCron;

    @Column(name = "last_skip_at")
    private OffsetDateTime lastSkipAt;

    @Column(name = "last_error_at")
    private OffsetDateTime lastErrorAt;

    @Column(name = "last_error", columnDefinition = "text")
    private String lastError;
}
