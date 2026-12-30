package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "system_config")
public class SystemConfig {

    @Id
    private Long id = 1L;

    @Column(name = "product_name", nullable = false, length = 128)
    private String productName;

    @Column(name = "product_version", nullable = false, length = 64)
    private String productVersion;

    @Column(name = "product_intro", columnDefinition = "text")
    private String productIntro;

    @Column(name = "logo_file_name", length = 255)
    private String logoFileName;

    @Column(name = "license_key", columnDefinition = "text")
    private String licenseKey;

    @Column(name = "license_org", length = 256)
    private String licenseOrg;

    @Column(name = "license_expire_at")
    private LocalDate licenseExpireAt;

    @Column(name = "license_status", nullable = false, length = 32)
    private String licenseStatus = "NONE";

    @Column(name = "license_updated_at")
    private OffsetDateTime licenseUpdatedAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @Column(name = "smtp_enabled", nullable = false)
    private boolean smtpEnabled;

    @Column(name = "smtp_host", length = 256)
    private String smtpHost;

    @Column(name = "smtp_port", nullable = false)
    private int smtpPort = 587;

    @Column(name = "smtp_username", length = 256)
    private String smtpUsername;

    @Column(name = "smtp_password", columnDefinition = "text")
    private String smtpPassword;

    @Column(name = "smtp_from", length = 256)
    private String smtpFrom;

    @Column(name = "smtp_starttls", nullable = false)
    private boolean smtpStarttls = true;

    /** 态势整包。6 段 cron，时区上海。保存后下一轮才按新表达式跑。 */
    @Column(name = "posture_snapshot_cron", nullable = false, length = 64)
    private String postureSnapshotCron = "0 8/15 * * * *";

    /** 没筛选且能看全部数据时的列表条数。不拿来当筛选后的总数。 */
    @Column(name = "vuln_list_count_cron", nullable = false, length = 64)
    private String vulnListCountCron = "0 1/5 * * * *";
}
