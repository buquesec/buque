package com.vuln.platform.auth;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import javax.imageio.ImageIO;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.AffineTransform;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 登录失败计数、临时锁定与图形验证码（内存，单实例足够当前部署形态）。
 */
@Service
public class LoginGuardService {

    static {
        System.setProperty("java.awt.headless", "true");
    }

    private static final String CAPTCHA_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final int CAPTCHA_LEN = 4;
    private static final Duration CAPTCHA_TTL = Duration.ofMinutes(5);
    private static final int MAX_CAPTCHA = 2000;

    private final SecureRandom random = new SecureRandom();
    private final ConcurrentHashMap<String, Attempt> attempts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Captcha> captchas = new ConcurrentHashMap<>();

    @Value("${vuln.auth.login.captcha-after-failures:1}")
    private int captchaAfterFailures;

    @Value("${vuln.auth.login.lock-after-failures:5}")
    private int lockAfterFailures;

    @Value("${vuln.auth.login.lock-minutes:10}")
    private int lockMinutes;

    public void assertAllowed(String username, String ip, String captchaId, String captchaCode) {
        purge();
        String key = attemptKey(username, ip);
        Attempt attempt = attempts.get(key);
        if (attempt != null && attempt.lockedUntil != null && Instant.now().isBefore(attempt.lockedUntil)) {
            throwFailure(HttpStatus.TOO_MANY_REQUESTS, lockMessage(attempt.lockedUntil), true, true);
        }
        if (attempt != null && attempt.lockedUntil != null && !Instant.now().isBefore(attempt.lockedUntil)) {
            attempts.remove(key);
            attempt = null;
        }
        if (captchaRequired(attempt)) {
            verifyCaptcha(captchaId, captchaCode);
        }
    }

    public void recordFailure(String username, String ip) {
        Instant now = Instant.now();
        attempts.compute(attemptKey(username, ip), (k, existing) -> {
            int fails = existing == null ? 1 : existing.fails + 1;
            Instant lockedUntil = fails >= Math.max(lockAfterFailures, 1)
                    ? now.plus(Duration.ofMinutes(Math.max(lockMinutes, 1)))
                    : null;
            return new Attempt(fails, lockedUntil);
        });
    }

    public void clear(String username, String ip) {
        attempts.remove(attemptKey(username, ip));
    }

    public LoginDeniedException enrichFailure(ResponseStatusException ex, String username, String ip) {
        Attempt attempt = attempts.get(attemptKey(username, ip));
        boolean locked = attempt != null && attempt.lockedUntil != null && Instant.now().isBefore(attempt.lockedUntil);
        HttpStatus status = locked ? HttpStatus.TOO_MANY_REQUESTS : HttpStatus.valueOf(ex.getStatusCode().value());
        String detail = locked
                ? lockMessage(attempt.lockedUntil)
                : (ex.getReason() == null ? "用户名/邮箱或密码错误" : ex.getReason());
        return new LoginDeniedException(status, detail, captchaRequired(attempt) || captchaAfterFailures <= 0, locked);
    }

    public Map<String, Object> issueCaptcha(String username, String ip) {
        purge();
        Attempt attempt = attempts.get(attemptKey(username, ip));
        boolean locked = attempt != null && attempt.lockedUntil != null && Instant.now().isBefore(attempt.lockedUntil);
        Captcha captcha = createCaptcha();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("required", captchaRequired(attempt) || captchaAfterFailures <= 0);
        body.put("locked", locked);
        body.put("lockSecondsRemaining", locked ? Math.max(0, Duration.between(Instant.now(), attempt.lockedUntil).toSeconds()) : 0);
        body.put("captchaId", captcha.id);
        body.put("imageBase64", "data:image/png;base64," + captcha.imageBase64);
        return body;
    }

    public static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            int comma = forwarded.indexOf(',');
            String first = (comma < 0 ? forwarded : forwarded.substring(0, comma)).trim();
            if (!first.isEmpty()) {
                return first;
            }
        }
        String ip = request.getRemoteAddr();
        return ip == null || ip.isBlank() ? "unknown" : ip;
    }

    private void verifyCaptcha(String captchaId, String captchaCode) {
        if (captchaId == null || captchaId.isBlank() || captchaCode == null || captchaCode.isBlank()) {
            throwFailure(HttpStatus.BAD_REQUEST, "请输入验证码", true, false);
        }
        Captcha captcha = captchas.remove(captchaId.trim());
        if (captcha == null || Instant.now().isAfter(captcha.expiresAt)) {
            throwFailure(HttpStatus.BAD_REQUEST, "验证码已失效，请刷新后重试", true, false);
        }
        if (!captcha.code.equalsIgnoreCase(captchaCode.trim())) {
            throwFailure(HttpStatus.BAD_REQUEST, "验证码错误", true, false);
        }
    }

    private boolean captchaRequired(Attempt attempt) {
        int threshold = Math.max(captchaAfterFailures, 0);
        if (threshold == 0) {
            return true;
        }
        return attempt != null && attempt.fails >= threshold;
    }

    private Captcha createCaptcha() {
        if (captchas.size() > MAX_CAPTCHA) {
            purge();
        }
        StringBuilder code = new StringBuilder(CAPTCHA_LEN);
        for (int i = 0; i < CAPTCHA_LEN; i++) {
            code.append(CAPTCHA_CHARS.charAt(random.nextInt(CAPTCHA_CHARS.length())));
        }
        String id = UUID.randomUUID().toString().replace("-", "");
        String image = renderPng(code.toString());
        Captcha captcha = new Captcha(id, code.toString(), image, Instant.now().plus(CAPTCHA_TTL));
        captchas.put(id, captcha);
        return captcha;
    }

    private String renderPng(String code) {
        int width = 128;
        int height = 40;
        BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(16, 22, 31));
            g.fillRect(0, 0, width, height);
            for (int i = 0; i < 6; i++) {
                g.setColor(new Color(40 + random.nextInt(80), 80 + random.nextInt(80), 90 + random.nextInt(80)));
                g.drawLine(random.nextInt(width), random.nextInt(height), random.nextInt(width), random.nextInt(height));
            }
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 22));
            FontMetrics fm = g.getFontMetrics();
            int x = 12;
            for (int i = 0; i < code.length(); i++) {
                g.setColor(new Color(180 + random.nextInt(50), 200 + random.nextInt(40), 220));
                AffineTransform old = g.getTransform();
                double angle = (random.nextDouble() - 0.5) * 0.45;
                int y = 28 + random.nextInt(4);
                g.rotate(angle, x, y);
                String ch = String.valueOf(code.charAt(i));
                g.drawString(ch, x, y);
                g.setTransform(old);
                x += Math.max(fm.charWidth(code.charAt(i)), 18) + 8;
            }
        } finally {
            g.dispose();
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            ImageIO.write(img, "png", out);
        } catch (IOException e) {
            throw new IllegalStateException("无法生成验证码", e);
        }
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    private void purge() {
        Instant now = Instant.now();
        captchas.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt));
        Iterator<Map.Entry<String, Attempt>> it = attempts.entrySet().iterator();
        while (it.hasNext()) {
            Attempt a = it.next().getValue();
            if (a.lockedUntil != null && now.isAfter(a.lockedUntil.plus(Duration.ofHours(1)))) {
                it.remove();
            }
        }
    }

    private String lockMessage(Instant lockedUntil) {
        long minutes = Math.max(1, Duration.between(Instant.now(), lockedUntil).toMinutes() + 1);
        return "登录失败次数过多，请 " + minutes + " 分钟后再试";
    }

    private static String attemptKey(String username, String ip) {
        String user = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        String addr = ip == null || ip.isBlank() ? "unknown" : ip.trim();
        return addr + "|" + user;
    }

    private static void throwFailure(HttpStatus status, String detail, boolean captchaRequired, boolean locked) {
        throw new LoginDeniedException(status, detail, captchaRequired, locked);
    }

    private record Attempt(int fails, Instant lockedUntil) {
    }

    private record Captcha(String id, String code, String imageBase64, Instant expiresAt) {
    }
}
