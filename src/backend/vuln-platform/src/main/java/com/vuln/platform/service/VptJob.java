package com.vuln.platform.service;

import com.vuln.platform.domain.VptModel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.ZoneId;
import java.time.ZonedDateTime;

@Slf4j
@Component
@RequiredArgsConstructor
public class VptJob {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final VptService vptService;
    private final VptModelService vptModelService;

    /** 每分钟看一次配置。到点才更新外部数据并全量重算，不在漏洞入库事务里调用。 */
    @Scheduled(cron = "0 * * * * *", zone = "Asia/Shanghai")
    public void tick() {
        try {
            VptModel model = vptModelService.current();
            if (!model.isScheduleEnabled() || !due(model)) {
                return;
            }
            log.info("VPT schedule fired: {} {:02d}:{:02d}", model.getScheduleCycle(), model.getScheduleHour(), model.getScheduleMinute());
            vptService.refreshFeedsBestEffort();
            vptService.submit("ALL", null);
        } catch (Exception e) {
            log.error("Scheduled VPT calculation was not started", e);
        }
    }

    private static boolean due(VptModel model) {
        ZonedDateTime now = ZonedDateTime.now(ZONE);
        if (now.getHour() != model.getScheduleHour() || now.getMinute() != model.getScheduleMinute()) {
            return false;
        }
        if ("WEEKLY".equalsIgnoreCase(model.getScheduleCycle())) {
            return now.getDayOfWeek().getValue() == model.getScheduleWeekday();
        }
        return true;
    }
}
