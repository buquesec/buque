package com.vuln.platform.util;

import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/** 界面用业务编号。与 V100 触发器同一规则，主键仍是数字。 */
public final class BizNos {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd");

    private BizNos() {
    }

    public static String vulnNo(long id, OffsetDateTime createdAt) {
        return format("VUL", id, createdAt);
    }

    public static String taskNo(long id, OffsetDateTime createdAt) {
        return format("TSK", id, createdAt);
    }

    private static String format(String prefix, long id, OffsetDateTime createdAt) {
        OffsetDateTime when = createdAt == null ? OffsetDateTime.now(ZONE) : createdAt;
        String day = when.atZoneSameInstant(ZONE).toLocalDate().format(DAY);
        return prefix + "-" + day + "-" + String.format("%08d", id);
    }
}
