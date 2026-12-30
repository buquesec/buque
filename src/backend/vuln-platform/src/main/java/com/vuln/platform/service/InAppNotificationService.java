package com.vuln.platform.service;

import com.vuln.platform.domain.InAppMessage;
import com.vuln.platform.domain.NotificationEvent;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.InAppMessageRepository;
import com.vuln.platform.repository.NotificationEventRepository;
import com.vuln.platform.repository.SysUserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.persistence.criteria.Predicate;

@Slf4j
@Service
@RequiredArgsConstructor
public class InAppNotificationService {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([a-zA-Z0-9_]+)\\}");
    private static final int TITLE_MAX = 256;
    private static final int BODY_MAX = 2048;

    private final NotificationEventRepository notificationEventRepository;
    private final InAppMessageRepository inAppMessageRepository;
    private final SysUserRepository sysUserRepository;
    private final MailNotifyService mailNotifyService;

    @Transactional
    public void notifyEvent(String eventCode, Long recipientId, Long actorId, Long workOrderId,
                            Map<String, String> vars) {
        if (recipientId == null) {
            return;
        }
        notifyEvent(eventCode, List.of(recipientId), actorId, workOrderId, vars, null);
    }

    @Transactional
    public void notifyEvent(String eventCode, Collection<Long> recipientIds, Long actorId, Long workOrderId,
                            Map<String, String> vars) {
        notifyEvent(eventCode, recipientIds, actorId, workOrderId, vars, null);
    }

    @Transactional
    public void notifyEvent(String eventCode, Long recipientId, Long actorId, String linkPath,
                            Map<String, String> vars) {
        if (recipientId == null) {
            return;
        }
        notifyEvent(eventCode, List.of(recipientId), actorId, null, vars, linkPath);
    }

    @Transactional
    public void notifyEvent(String eventCode, Collection<Long> recipientIds, Long actorId, Long workOrderId,
                            Map<String, String> vars, String linkPath) {
        if (eventCode == null || eventCode.isBlank() || recipientIds == null || recipientIds.isEmpty()) {
            return;
        }
        NotificationEvent event = notificationEventRepository.findById(eventCode.trim()).orElse(null);
        if (event == null) {
            log.warn("notification event {} not found, skip", eventCode);
            return;
        }
        if (!event.isEnabled()) {
            return;
        }
        Map<String, String> safeVars = vars == null ? Map.of() : vars;
        String title = clip(render(event.getTitleTemplate(), safeVars), TITLE_MAX);
        String body = clip(render(event.getBodyTemplate(), safeVars), BODY_MAX);
        if (title.isBlank()) {
            title = event.getName();
        }
        String link = linkPath;
        if ((link == null || link.isBlank()) && workOrderId != null) {
            link = "/work-orders/" + workOrderId;
        }
        OffsetDateTime now = OffsetDateTime.now();
        LinkedHashSet<Long> unique = new LinkedHashSet<>();
        for (Long id : recipientIds) {
            if (id != null) {
                unique.add(id);
            }
        }
        List<MailNotifyService.Outbound> mails = new ArrayList<>();
        String mailBody = mailNotifyService.withLink(body.isBlank() ? title : body, link);
        for (Long userId : unique) {
            if (event.isSkipSelf() && actorId != null && actorId.equals(userId)) {
                continue;
            }
            SysUser user = sysUserRepository.findById(userId).orElse(null);
            if (user == null || !"ACTIVE".equalsIgnoreCase(user.getStatus())) {
                continue;
            }
            InAppMessage msg = new InAppMessage();
            msg.setUserId(userId);
            msg.setEventCode(event.getCode());
            msg.setTitle(title);
            msg.setBody(body.isBlank() ? title : body);
            msg.setLinkPath(link);
            msg.setWorkOrderId(workOrderId);
            msg.setActorId(actorId);
            msg.setCreatedAt(now);
            inAppMessageRepository.save(msg);
            String email = user.getEmail();
            if (email != null && !email.isBlank()) {
                mails.add(new MailNotifyService.Outbound(email.trim(), title, mailBody));
            }
        }
        mailNotifyService.sendAfterCommit(mails);
    }

    @Transactional(readOnly = true)
    public Page<Map<String, Object>> list(Long userId, String keyword, String readStatus, String eventCode,
                                          String from, String to, int page, int size) {
        int safeSize = Math.min(Math.max(size, 1), 100);
        int safePage = Math.max(page, 0);
        String kw = blankToNull(keyword);
        String status = readStatus == null ? "ALL" : readStatus.trim().toUpperCase(Locale.ROOT);
        String event = blankToNull(eventCode);
        OffsetDateTime fromAt = parseDayStart(from);
        OffsetDateTime toAt = parseDayEnd(to);
        Specification<InAppMessage> spec = (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            preds.add(cb.equal(root.get("userId"), userId));
            if (kw != null) {
                String pattern = "%" + kw.toLowerCase(Locale.ROOT) + "%";
                preds.add(cb.or(
                        cb.like(cb.lower(cb.coalesce(root.get("title"), "")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("body"), "")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("eventCode"), "")), pattern)));
            }
            if ("UNREAD".equals(status)) {
                preds.add(cb.isNull(root.get("readAt")));
            } else if ("READ".equals(status)) {
                preds.add(cb.isNotNull(root.get("readAt")));
            }
            if (event != null) {
                preds.add(cb.equal(root.get("eventCode"), event));
            }
            if (fromAt != null) {
                preds.add(cb.greaterThanOrEqualTo(root.get("createdAt"), fromAt));
            }
            if (toAt != null) {
                preds.add(cb.lessThanOrEqualTo(root.get("createdAt"), toAt));
            }
            return cb.and(preds.toArray(Predicate[]::new));
        };
        return inAppMessageRepository
                .findAll(spec, PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "createdAt")))
                .map(this::toView);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> preview(Long userId) {
        return inAppMessageRepository.findTop8ByUserIdAndReadAtIsNullOrderByCreatedAtDesc(userId).stream()
                .map(this::toView)
                .toList();
    }

    @Transactional(readOnly = true)
    public long unreadCount(Long userId) {
        return inAppMessageRepository.countByUserIdAndReadAtIsNull(userId);
    }

    @Transactional
    public Map<String, Object> markRead(Long userId, Long id) {
        InAppMessage msg = inAppMessageRepository.findByIdAndUserId(id, userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "消息不存在"));
        if (msg.getReadAt() == null) {
            msg.setReadAt(OffsetDateTime.now());
            inAppMessageRepository.save(msg);
        }
        return toView(msg);
    }

    @Transactional
    public Map<String, Object> markAllRead(Long userId) {
        int n = inAppMessageRepository.markAllRead(userId, OffsetDateTime.now());
        return Map.of("updated", n);
    }

    public Map<String, Object> toView(InAppMessage m) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", m.getId());
        out.put("eventCode", m.getEventCode());
        out.put("title", m.getTitle());
        out.put("body", m.getBody());
        out.put("linkPath", m.getLinkPath());
        out.put("workOrderId", m.getWorkOrderId());
        out.put("read", m.getReadAt() != null);
        out.put("readAt", m.getReadAt());
        out.put("createdAt", m.getCreatedAt());
        return out;
    }

    static String render(String template, Map<String, String> vars) {
        if (template == null || template.isBlank()) {
            return "";
        }
        Matcher matcher = PLACEHOLDER.matcher(template);
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            String key = matcher.group(1);
            String val = vars.get(key);
            matcher.appendReplacement(sb, Matcher.quoteReplacement(val == null ? "" : val));
        }
        matcher.appendTail(sb);
        return sb.toString().replaceAll("[ \\t]+", " ").trim();
    }

    private static String clip(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static String blankToNull(String v) {
        if (v == null) {
            return null;
        }
        String t = v.trim();
        return t.isEmpty() ? null : t;
    }

    private static OffsetDateTime parseDayStart(String raw) {
        LocalDate d = parseDay(raw);
        return d == null ? null : d.atStartOfDay(ZoneId.of("Asia/Shanghai")).toOffsetDateTime();
    }

    private static OffsetDateTime parseDayEnd(String raw) {
        LocalDate d = parseDay(raw);
        return d == null ? null : d.plusDays(1).atStartOfDay(ZoneId.of("Asia/Shanghai")).toOffsetDateTime().minusNanos(1);
    }

    private static LocalDate parseDay(String raw) {
        String s = blankToNull(raw);
        if (s == null) {
            return null;
        }
        try {
            if (s.length() >= 10) {
                return LocalDate.parse(s.substring(0, 10));
            }
            return LocalDate.parse(s);
        } catch (Exception e) {
            return null;
        }
    }
}
