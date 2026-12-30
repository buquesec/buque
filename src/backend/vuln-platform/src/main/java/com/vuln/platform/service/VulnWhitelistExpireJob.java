package com.vuln.platform.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class VulnWhitelistExpireJob {

    private final VulnWhitelistService whitelistService;
    private final WhitelistExpiryRemindService remindService;

    /** Every hour: expire due whitelist rules, then send expiry reminders. */
    @Scheduled(cron = "0 25 * * * *")
    public void expireDue() {
        try {
            int n = whitelistService.expireDueRules();
            if (n > 0) {
                log.info("Expired {} whitelist rules", n);
            }
        } catch (Exception e) {
            log.error("Whitelist expire job failed", e);
        }
        try {
            int n = remindService.remindDue();
            if (n > 0) {
                log.info("Sent {} whitelist expiry reminders", n);
            }
        } catch (Exception e) {
            log.error("Whitelist expiry remind job failed", e);
        }
    }
}
