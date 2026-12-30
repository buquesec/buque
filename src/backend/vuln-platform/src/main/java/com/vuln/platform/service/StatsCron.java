package com.vuln.platform.service;

import org.springframework.http.HttpStatus;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;

/**
 * 统计刷新只用 6 段 cron，秒固定为 0，相邻两次至少隔 1 分钟。时区由调度器固定为上海。
 */
public final class StatsCron {

    public static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    public static final String DEFAULT_POSTURE = "0 8/15 * * * *";
    public static final String DEFAULT_LIST = "0 1/5 * * * *";

    private StatsCron() {
    }

    public static String check(String raw, String label) {
        if (raw == null || raw.isBlank()) {
            throw bad(label + "：请填写 cron");
        }
        String expr = raw.trim();
        if (expr.length() > 64) {
            throw bad(label + "：表达式过长");
        }
        String[] parts = expr.split("\\s+");
        if (parts.length != 6) {
            throw bad(label + "：按 6 段填写，秒 分 时 日 月 周。例如 0 8/15 * * * *");
        }
        if (!"0".equals(parts[0])) {
            throw bad(label + "：秒请填 0");
        }
        CronExpression cron;
        try {
            cron = CronExpression.parse(expr);
        } catch (IllegalArgumentException ex) {
            throw bad(label + "：这表达式不能用");
        }
        LocalDateTime first = cron.next(LocalDateTime.now(ZONE));
        if (first == null) {
            throw bad(label + "：这表达式不会执行");
        }
        LocalDateTime second = cron.next(first);
        if (second == null || Duration.between(first, second).getSeconds() < 60) {
            throw bad(label + "：两次触发至少隔 1 分钟");
        }
        return expr;
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
