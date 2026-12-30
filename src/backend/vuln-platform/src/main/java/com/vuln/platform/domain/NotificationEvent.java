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
@Table(name = "notification_event")
public class NotificationEvent {

    @Id
    @Column(length = 64)
    private String code;

    @Column(nullable = false, length = 128)
    private String name;

    @Column(length = 512)
    private String description;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(name = "skip_self", nullable = false)
    private boolean skipSelf = true;

    @Column(name = "title_template", nullable = false, length = 256)
    private String titleTemplate;

    @Column(name = "body_template", nullable = false, length = 2048)
    private String bodyTemplate;

    @Column(length = 1024)
    private String placeholders;

    @Column(name = "sort_order", nullable = false)
    private int sortOrder;

    /** 白名单到期提醒：提前天数。其他事件为空。 */
    @Column(name = "lead_days")
    private Integer leadDays;

    /** 白名单到期提醒：最多提醒次数。其他事件为空。 */
    @Column(name = "remind_times")
    private Integer remindTimes;

    /** 白名单到期提醒接收人：OWNER、ADMIN、CREATOR，逗号分隔。 */
    @Column(name = "remind_targets", length = 64)
    private String remindTargets;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
