package com.vuln.platform.service;

import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.scheduling.support.CronTrigger;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 两条计划各自登记。保存后取消尚未执行的下一次，按新 cron 重挂。正在跑的一轮不打断。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class StatsRefreshScheduler {

    private final StatsRefreshRunner runner;
    private final SystemConfigService systemConfigService;

    private final ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
    private final AtomicBoolean postureRunning = new AtomicBoolean();
    private final AtomicBoolean listRunning = new AtomicBoolean();
    private volatile ScheduledFuture<?> postureFuture;
    private volatile ScheduledFuture<?> listFuture;

    @jakarta.annotation.PostConstruct
    public void start() {
        scheduler.setPoolSize(2);
        scheduler.setThreadNamePrefix("stats-refresh-");
        scheduler.initialize();
        reschedulePosture(readCron(true));
        rescheduleList(readCron(false));
        scheduler.schedule(this::runList, Instant.now().plusSeconds(8));
        scheduler.schedule(this::runPosture, Instant.now().plusSeconds(20));
    }

    @PreDestroy
    public void stop() {
        scheduler.shutdown();
    }

    public void reschedulePosture(String cron) {
        ScheduledFuture<?> prev = postureFuture;
        if (prev != null) {
            prev.cancel(false);
        }
        postureFuture = scheduler.schedule(this::runPosture, new CronTrigger(cron, StatsCron.ZONE));
    }

    public void rescheduleList(String cron) {
        ScheduledFuture<?> prev = listFuture;
        if (prev != null) {
            prev.cancel(false);
        }
        listFuture = scheduler.schedule(this::runList, new CronTrigger(cron, StatsCron.ZONE));
    }

    private void runPosture() {
        if (!postureRunning.compareAndSet(false, true)) {
            runner.markSkip(com.vuln.platform.domain.StatsRefreshState.POSTURE);
            return;
        }
        try {
            runner.refreshPosture(readCron(true));
        } catch (Exception ex) {
            log.warn("态势这一轮没算完", ex);
            runner.markError(com.vuln.platform.domain.StatsRefreshState.POSTURE, ex.getMessage());
        } finally {
            postureRunning.set(false);
        }
    }

    private void runList() {
        if (!listRunning.compareAndSet(false, true)) {
            runner.markSkip(com.vuln.platform.domain.StatsRefreshState.LIST_COUNT);
            return;
        }
        try {
            runner.refreshListCounts(readCron(false));
        } catch (Exception ex) {
            log.warn("列表条数这一轮没算完", ex);
            runner.markError(com.vuln.platform.domain.StatsRefreshState.LIST_COUNT, ex.getMessage());
        } finally {
            listRunning.set(false);
        }
    }

    private String readCron(boolean posture) {
        try {
            var cfg = systemConfigService.require();
            String raw = posture ? cfg.getPostureSnapshotCron() : cfg.getVulnListCountCron();
            return StatsCron.check(raw, posture ? "态势整包" : "列表全库条数");
        } catch (Exception ex) {
            log.warn("统计 cron 无效，改用默认：{}", ex.getMessage());
            return posture ? StatsCron.DEFAULT_POSTURE : StatsCron.DEFAULT_LIST;
        }
    }
}
