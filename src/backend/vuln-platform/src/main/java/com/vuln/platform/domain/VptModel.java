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
@Table(name = "vpt_model")
public class VptModel {

    @Id
    private Short id;

    @Column(name = "cvss_multiplier", nullable = false)
    private int cvssMultiplier;

    @Column(name = "cvss_cap", nullable = false)
    private int cvssCap;

    @Column(name = "severity_critical", nullable = false)
    private int severityCritical;

    @Column(name = "severity_high", nullable = false)
    private int severityHigh;

    @Column(name = "severity_medium", nullable = false)
    private int severityMedium;

    @Column(name = "severity_low", nullable = false)
    private int severityLow;

    @Column(name = "exposure_public", nullable = false)
    private int exposurePublic;

    @Column(name = "exposure_internal", nullable = false)
    private int exposureInternal;

    @Column(name = "cert_level4", nullable = false)
    private int certLevel4;

    @Column(name = "cert_level3", nullable = false)
    private int certLevel3;

    @Column(name = "cert_level2", nullable = false)
    private int certLevel2;

    @Column(name = "cert_level1", nullable = false)
    private int certLevel1;

    @Column(name = "cert_other", nullable = false)
    private int certOther;

    @Column(name = "regulatory_hit", nullable = false)
    private int regulatoryHit;

    @Column(name = "epss_multiplier", nullable = false)
    private int epssMultiplier;

    @Column(name = "epss_cap", nullable = false)
    private int epssCap;

    @Column(name = "score_cap", nullable = false)
    private int scoreCap;

    @Column(name = "level_p0", nullable = false)
    private int levelP0;

    @Column(name = "level_p1", nullable = false)
    private int levelP1;

    @Column(name = "level_p2", nullable = false)
    private int levelP2;

    @Column(name = "kev_floor_score", nullable = false)
    private int kevFloorScore;

    @Column(name = "kev_exposed_floor_score", nullable = false)
    private int kevExposedFloorScore;

    @Column(name = "schedule_enabled", nullable = false)
    private boolean scheduleEnabled;

    @Column(name = "schedule_cycle", nullable = false, length = 16)
    private String scheduleCycle;

    @Column(name = "schedule_hour", nullable = false)
    private int scheduleHour;

    @Column(name = "schedule_minute", nullable = false)
    private int scheduleMinute;

    @Column(name = "schedule_weekday", nullable = false)
    private int scheduleWeekday;

    @Column(name = "whitelist_soon_days", nullable = false)
    private int whitelistSoonDays;

    @Column(name = "whitelist_soon_points", nullable = false)
    private int whitelistSoonPoints;

    @Column(name = "sla_push_enabled", nullable = false)
    private boolean slaPushEnabled;

    @Column(name = "sla_p0_days", nullable = false)
    private int slaP0Days = 7;

    @Column(name = "sla_p1_days", nullable = false)
    private int slaP1Days = 15;

    @Column(name = "sla_p2_days", nullable = false)
    private int slaP2Days = 30;

    @Column(name = "sla_p3_days", nullable = false)
    private int slaP3Days = 90;

    @Column(name = "epss_url", length = 512)
    private String epssUrl;

    @Column(name = "kev_url", length = 512)
    private String kevUrl;

    @Column(name = "epss_file_name", length = 255)
    private String epssFileName;

    @Column(name = "epss_imported_at")
    private OffsetDateTime epssImportedAt;

    @Column(name = "epss_updated_count")
    private Integer epssUpdatedCount;

    @Column(name = "kev_file_name", length = 255)
    private String kevFileName;

    @Column(name = "kev_imported_at")
    private OffsetDateTime kevImportedAt;

    @Column(name = "kev_count")
    private Integer kevCount;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
