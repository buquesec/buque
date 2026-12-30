package com.vuln.platform.service;

import com.vuln.platform.domain.NotificationEvent;
import com.vuln.platform.repository.NotificationEventRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class NotificationEventService {

    /** 各事件真正会替换、且适合写进该条文案的变量（不含收信人自己的姓名）。 */
    private static final Map<String, String> PLACEHOLDERS_BY_CODE = Map.of(
            "WORK_ORDER_NEW", "ticketNo, title, stageName, itemCount, actorName, remarkLine",
            "WORK_ORDER_REASSIGN", "ticketNo, title, stageName, actorName, remarkLine",
            "WORK_ORDER_REASSIGN_FROM", "ticketNo, title, stageName, actorName, newAssigneeName",
            "APPROVAL_PENDING", "ticketNo, title, fromStageName, toStageName, submitterName, remarkLine",
            "APPROVAL_PASSED", "ticketNo, title, fromStageName, toStageName, actorName",
            "APPROVAL_REJECTED", "ticketNo, title, fromStageName, toStageName, actorName, remarkLine",
            "WHITELIST_EXPIRING", "ruleNo, expiresAt, daysLeft, daysLeftText, reason"
    );

    private final NotificationEventRepository notificationEventRepository;

    @Transactional(readOnly = true)
    public List<Map<String, Object>> list() {
        return notificationEventRepository.findAllByOrderBySortOrderAscCodeAsc().stream()
                .map(this::toView)
                .toList();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(String code) {
        return toView(require(code));
    }

    @Transactional
    public Map<String, Object> update(String code, Map<String, Object> body) {
        NotificationEvent e = require(code);
        if (body.containsKey("enabled")) {
            e.setEnabled(bool(body.get("enabled")));
        }
        if (body.containsKey("skipSelf")) {
            e.setSkipSelf(bool(body.get("skipSelf")));
        }
        String title = str(body.get("titleTemplate"));
        if (title != null) {
            if (title.length() > 256) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "标题模板最长 256 字");
            }
            e.setTitleTemplate(title);
        }
        String bodyTpl = str(body.get("bodyTemplate"));
        if (bodyTpl != null) {
            if (bodyTpl.length() > 2048) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "正文模板最长 2048 字");
            }
            e.setBodyTemplate(bodyTpl);
        }
        if (e.getTitleTemplate() == null || e.getTitleTemplate().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写标题模板");
        }
        if (e.getBodyTemplate() == null || e.getBodyTemplate().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写正文模板");
        }
        if ("WHITELIST_EXPIRING".equals(e.getCode())) {
            e.setLeadDays(readRange(body.get("leadDays"), e.getLeadDays(), 1, 90, "提前提醒天数"));
            e.setRemindTimes(readRange(body.get("remindTimes"), e.getRemindTimes(), 1, 30, "提醒次数"));
            e.setRemindTargets(targets(body.get("remindTargets"), e.getRemindTargets()));
        }
        e.setUpdatedAt(OffsetDateTime.now());
        return toView(notificationEventRepository.save(e));
    }

    public Map<String, Object> toView(NotificationEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", e.getCode());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("enabled", e.isEnabled());
        m.put("skipSelf", e.isSkipSelf());
        m.put("titleTemplate", e.getTitleTemplate());
        m.put("bodyTemplate", e.getBodyTemplate());
        m.put("placeholders", PLACEHOLDERS_BY_CODE.getOrDefault(e.getCode(),
                e.getPlaceholders() == null ? "" : e.getPlaceholders()));
        m.put("leadDays", e.getLeadDays());
        m.put("remindTimes", e.getRemindTimes());
        m.put("remindTargets", e.getRemindTargets());
        m.put("sortOrder", e.getSortOrder());
        m.put("updatedAt", e.getUpdatedAt());
        return m;
    }

    private NotificationEvent require(String code) {
        if (code == null || code.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "缺少事件编码");
        }
        return notificationEventRepository.findById(code.trim())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "通知事件不存在"));
    }

    private static String str(Object v) {
        if (v == null) {
            return null;
        }
        String s = String.valueOf(v).trim();
        return s.isEmpty() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static boolean bool(Object v) {
        if (v instanceof Boolean b) {
            return b;
        }
        return Boolean.parseBoolean(String.valueOf(v));
    }

    private static int readRange(Object raw, Integer current, int min, int max, String label) {
        if (raw == null || String.valueOf(raw).isBlank()) {
            int value = current == null ? min : current;
            if (value < min || value > max) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + "须在 " + min + " 到 " + max + " 之间");
            }
            return value;
        }
        int value;
        try {
            value = raw instanceof Number number ? number.intValue() : Integer.parseInt(String.valueOf(raw).trim());
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + "不是整数");
        }
        if (value < min || value > max) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + "须在 " + min + " 到 " + max + " 之间");
        }
        return value;
    }

    private static String targets(Object raw, String current) {
        String text;
        if (raw instanceof java.util.Collection<?> list) {
            text = list.stream().map(String::valueOf).reduce((a, b) -> a + "," + b).orElse("");
        } else {
            text = raw == null ? "" : String.valueOf(raw);
        }
        java.util.LinkedHashSet<String> picked = new java.util.LinkedHashSet<>();
        for (String part : text.split(",")) {
            String token = part.trim().toUpperCase();
            if ("OWNER".equals(token) || "ADMIN".equals(token) || "CREATOR".equals(token)) {
                picked.add(token);
            }
        }
        if (picked.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一类通知对象");
        }
        return String.join(",", picked);
    }
}
