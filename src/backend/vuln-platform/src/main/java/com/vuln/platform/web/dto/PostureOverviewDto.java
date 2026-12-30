package com.vuln.platform.web.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDate;
import java.util.List;

@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class PostureOverviewDto {

    private String range;
    private LocalDate from;
    private LocalDate to;
    private Long projectId;
    /** 快照已写好。false 时页面只说明还没有统计，不把 0 当成结果。 */
    @Builder.Default
    private boolean ready = false;
    private String emptyMessage;
    /** 这一份数算完的时间，给页面显示「统计截至」。 */
    private String computedAtText;
    /** 生成这一份数时用的 cron，不是配置里刚改、还没跑的那条。 */
    private String planCron;
    private Kpis kpis;
    private List<SystemTop> systemTop;
    private Series3 stockTrend;
    private List<NameRank> highNameRank;
    private SeriesHigh highTrend;

    @Getter
    @Setter
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Kpis {
        private long pending;
        private long pendingWoW;
        private long highOpen;
        private long criticalOpen;
        private long newCount;
        private long closedCount;
        private long regulatoryOpen;
        private long regulatoryOverdue;
        private long workOrderOverdue;
        private long workOrderPendingApproval;
        private long gateFail;
    }

    @Getter
    @Setter
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class SystemTop {
        private Long id;
        private String name;
        private long pending;
        private long high;
    }

    @Getter
    @Setter
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class NameRank {
        private String name;
        private String severity;
        private long open;
    }

    @Getter
    @Setter
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Series3 {
        private List<String> labels;
        private List<Long> stock;
        private List<Long> opened;
        private List<Long> closed;
    }

    @Getter
    @Setter
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class SeriesHigh {
        private List<String> labels;
        private List<Long> criticalOpen;
        private List<Long> highOpen;
        private List<Long> opened;
        private List<Long> closed;
    }
}
