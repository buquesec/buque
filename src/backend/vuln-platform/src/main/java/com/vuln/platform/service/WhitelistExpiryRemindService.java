package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.NotificationEvent;
import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnWhitelistRule;
import com.vuln.platform.domain.WhitelistExpiryRemind;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.NotificationEventRepository;
import com.vuln.platform.repository.RoleRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.repository.UserRoleRepository;
import com.vuln.platform.repository.VulnWhitelistRuleRepository;
import com.vuln.platform.repository.WhitelistExpiryRemindRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class WhitelistExpiryRemindService {

    static final String EVENT = "WHITELIST_EXPIRING";
    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final NotificationEventRepository notificationEventRepository;
    private final VulnWhitelistRuleRepository ruleRepository;
    private final WhitelistExpiryRemindRepository remindRepository;
    private final SysUserRepository sysUserRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final RoleRepository roleRepository;
    private final UserRoleRepository userRoleRepository;
    private final InAppNotificationService inAppNotificationService;

    @Transactional
    public int remindDue() {
        NotificationEvent event = notificationEventRepository.findById(EVENT).orElse(null);
        if (event == null || !event.isEnabled()) {
            return 0;
        }
        int leadDays = event.getLeadDays() == null ? 0 : event.getLeadDays();
        int times = event.getRemindTimes() == null ? 0 : event.getRemindTimes();
        if (leadDays < 1 || times < 1) {
            return 0;
        }
        LocalDate today = LocalDate.now(ZONE);
        Set<String> targets = parseTargets(event.getRemindTargets());
        Set<Long> admins = targets.contains("ADMIN") ? adminUserIds() : Set.of();
        int sent = 0;
        for (VulnWhitelistRule rule : ruleRepository.findByStatusAndExpiresAtIsNotNull("ACTIVE")) {
            if (due(rule, today, leadDays, times) && send(rule, today, targets, admins)) {
                sent++;
            }
        }
        return sent;
    }

    private boolean due(VulnWhitelistRule rule, LocalDate today, int leadDays, int times) {
        if (rule.getExpiresAt() == null) {
            return false;
        }
        LocalDate expires = rule.getExpiresAt().atZoneSameInstant(ZONE).toLocalDate();
        long daysLeft = ChronoUnit.DAYS.between(today, expires);
        if (daysLeft < 0 || daysLeft > leadDays) {
            return false;
        }
        long already = remindRepository.countByRuleId(rule.getId());
        if (already >= times || remindRepository.existsByRuleIdAndSentOn(rule.getId(), today)) {
            return false;
        }
        int remainingSlots = times - (int) already;
        int threshold = leadDays * remainingSlots / times;
        return daysLeft <= threshold || daysLeft == 0;
    }

    private boolean send(VulnWhitelistRule rule, LocalDate today, Set<String> targets, Set<Long> admins) {
        Set<Long> recipients = recipients(rule, targets, admins);
        if (recipients.isEmpty()) {
            return false;
        }
        LocalDate expires = rule.getExpiresAt().atZoneSameInstant(ZONE).toLocalDate();
        long daysLeft = ChronoUnit.DAYS.between(today, expires);
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("ruleNo", rule.getRuleNo() == null ? "" : rule.getRuleNo());
        vars.put("expiresAt", rule.getExpiresAt().atZoneSameInstant(ZONE).format(WHEN));
        vars.put("daysLeft", String.valueOf(daysLeft));
        vars.put("daysLeftText", daysLeft <= 0 ? "今天到期" : daysLeft + " 天");
        vars.put("reason", rule.getReason() == null ? "" : rule.getReason());
        inAppNotificationService.notifyEvent(EVENT, recipients, null, null, vars, "/vulnerabilities/whitelist");
        WhitelistExpiryRemind row = new WhitelistExpiryRemind();
        row.setRuleId(rule.getId());
        row.setSentOn(today);
        row.setSentAt(OffsetDateTime.now());
        remindRepository.save(row);
        return true;
    }

    private Set<Long> recipients(VulnWhitelistRule rule, Set<String> targets, Set<Long> admins) {
        Set<Long> ids = new LinkedHashSet<>();
        if (targets.contains("OWNER")) {
            Long owner = ownerOf(rule);
            if (owner != null) {
                ids.add(owner);
            }
        }
        if (targets.contains("ADMIN")) {
            ids.addAll(admins);
        }
        if (targets.contains("CREATOR") && rule.getCreatedBy() != null) {
            ids.add(rule.getCreatedBy());
        }
        ids.removeIf(id -> {
            SysUser user = sysUserRepository.findById(id).orElse(null);
            return user == null || !"ACTIVE".equalsIgnoreCase(user.getStatus());
        });
        return ids;
    }

    private Long ownerOf(VulnWhitelistRule rule) {
        if (rule.getScopeType() == ScopeType.APP_SUBSYSTEM && rule.getScopeAppSubsystemId() != null) {
            AppSubsystem sub = appSubsystemRepository.findById(rule.getScopeAppSubsystemId()).orElse(null);
            if (sub == null) {
                return null;
            }
            if (sub.getOwnerUserId() != null) {
                return sub.getOwnerUserId();
            }
            if (sub.getAppSystemId() == null) {
                return null;
            }
            return appSystemRepository.findById(sub.getAppSystemId()).map(AppSystem::getOwnerUserId).orElse(null);
        }
        if (rule.getScopeType() == ScopeType.APP_SYSTEM && rule.getScopeAppSystemId() != null) {
            return appSystemRepository.findById(rule.getScopeAppSystemId()).map(AppSystem::getOwnerUserId).orElse(null);
        }
        return null;
    }

    private Set<Long> adminUserIds() {
        return roleRepository.findByCode("PLATFORM_ADMIN")
                .map(role -> userRoleRepository.findByRoleId(role.getId()).stream()
                        .map(rel -> rel.getUserId())
                        .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new)))
                .orElseGet(LinkedHashSet::new);
    }

    private static Set<String> parseTargets(String raw) {
        Set<String> targets = new LinkedHashSet<>();
        if (raw != null) {
            for (String part : raw.split(",")) {
                String token = part.trim().toUpperCase();
                if (!token.isEmpty()) {
                    targets.add(token);
                }
            }
        }
        if (targets.isEmpty()) {
            targets.add("OWNER");
        }
        return targets;
    }
}
