package com.vuln.platform.auth;

import com.vuln.platform.service.PasswordPolicyService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class SessionStore {

    public static final class Session {
        private final String token;
        private final Long userId;
        private final String username;
        private final Instant createdAt;
        private volatile Instant lastAccessAt;
        private volatile boolean mustChangePassword;

        public Session(String token, Long userId, String username, Instant createdAt, Instant lastAccessAt,
                       boolean mustChangePassword) {
            this.token = token;
            this.userId = userId;
            this.username = username;
            this.createdAt = createdAt;
            this.lastAccessAt = lastAccessAt;
            this.mustChangePassword = mustChangePassword;
        }

        public String token() {
            return token;
        }

        public Long userId() {
            return userId;
        }

        public String username() {
            return username;
        }

        public Instant createdAt() {
            return createdAt;
        }

        public Instant lastAccessAt() {
            return lastAccessAt;
        }

        void touch(Instant now) {
            this.lastAccessAt = now;
        }

        public boolean mustChangePassword() {
            return mustChangePassword;
        }

        void setMustChangePassword(boolean mustChangePassword) {
            this.mustChangePassword = mustChangePassword;
        }
    }

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final ObjectProvider<PasswordPolicyService> passwordPolicyProvider;

    /** 空闲超时（无请求），默认 30 分钟；优先读密码策略 */
    @Value("${vuln.auth.session-idle-timeout-minutes:30}")
    private long yamlIdleTimeoutMinutes;

    /** 绝对最长存活，默认 8 小时（从登录起算） */
    @Value("${vuln.auth.session-max-lifetime-minutes:480}")
    private long yamlMaxLifetimeMinutes;

    public SessionStore(ObjectProvider<PasswordPolicyService> passwordPolicyProvider) {
        this.passwordPolicyProvider = passwordPolicyProvider;
    }

    public long idleTimeoutMinutes() {
        PasswordPolicyService svc = passwordPolicyProvider.getIfAvailable();
        if (svc != null) {
            return Math.max(1, svc.require().getIdleTimeoutMinutes());
        }
        return Math.max(1, yamlIdleTimeoutMinutes);
    }

    public long maxLifetimeMinutes() {
        PasswordPolicyService svc = passwordPolicyProvider.getIfAvailable();
        if (svc != null) {
            return Math.max(idleTimeoutMinutes(), svc.require().getMaxLifetimeMinutes());
        }
        return Math.max(idleTimeoutMinutes(), yamlMaxLifetimeMinutes);
    }

    public Session create(Long userId, String username) {
        return create(userId, username, false);
    }

    public Session create(Long userId, String username, boolean mustChangePassword) {
        Instant now = Instant.now();
        String token = UUID.randomUUID().toString().replace("-", "");
        Session session = new Session(token, userId, username, now, now, mustChangePassword);
        sessions.put(token, session);
        purgeExpired(now);
        return session;
    }

    public void clearMustChangePassword(String token) {
        if (token == null || token.isBlank()) {
            return;
        }
        Session session = sessions.get(token);
        if (session != null) {
            session.setMustChangePassword(false);
        }
    }

    /**
     * 查找并滑动续期；过期则移除并抛出 401。
     */
    public Optional<Session> find(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        Session session = sessions.get(token);
        if (session == null) {
            return Optional.empty();
        }
        Instant now = Instant.now();
        String reason = expiryReason(session, now);
        if (reason != null) {
            sessions.remove(token, session);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, reason);
        }
        session.touch(now);
        return Optional.of(session);
    }

    /** 只读校验（不续期），用于展示剩余时间 */
    public Optional<Session> peek(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        Session session = sessions.get(token);
        if (session == null) {
            return Optional.empty();
        }
        Instant now = Instant.now();
        if (expiryReason(session, now) != null) {
            sessions.remove(token, session);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public Instant idleDeadline(Session session) {
        return session.lastAccessAt().plus(Duration.ofMinutes(idleTimeoutMinutes()));
    }

    public Instant absoluteDeadline(Session session) {
        return session.createdAt().plus(Duration.ofMinutes(maxLifetimeMinutes()));
    }

    public Instant effectiveDeadline(Session session) {
        Instant idle = idleDeadline(session);
        Instant abs = absoluteDeadline(session);
        return idle.isBefore(abs) ? idle : abs;
    }

    public void remove(String token) {
        if (token != null) {
            sessions.remove(token);
        }
    }

    private String expiryReason(Session session, Instant now) {
        if (now.isAfter(absoluteDeadline(session))) {
            return "登录已超过最长有效期，请重新登录";
        }
        if (now.isAfter(idleDeadline(session))) {
            return "会话已超时（长时间未操作），请重新登录";
        }
        return null;
    }

    private void purgeExpired(Instant now) {
        Iterator<Map.Entry<String, Session>> it = sessions.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Session> e = it.next();
            if (expiryReason(e.getValue(), now) != null) {
                it.remove();
            }
        }
    }
}
