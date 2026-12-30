package com.vuln.platform.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class ProfileStatsJob {

    private final ProfileStatsAggregationService aggregationService;

    /** Hourly refresh of all scopes (snapshot + today's daily row). */
    @Scheduled(cron = "0 15 * * * *")
    public void hourlyRefresh() {
        try {
            aggregationService.refreshAllScopes(true);
        } catch (Exception e) {
            log.error("Hourly profile stats refresh failed", e);
        }
    }

    /** Daily full refresh at 02:10. */
    @Scheduled(cron = "0 10 2 * * *")
    public void dailyFullRefresh() {
        try {
            aggregationService.refreshAllScopes(true);
        } catch (Exception e) {
            log.error("Daily profile stats refresh failed", e);
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        Thread t = new Thread(() -> {
            try {
                log.info("Starting profile stats warmup...");
                aggregationService.refreshAllScopes(true);
            } catch (Exception e) {
                log.warn("Profile stats warmup failed: {}", e.getMessage());
            }
        }, "profile-stats-warmup");
        t.setDaemon(true);
        t.start();
    }
}
