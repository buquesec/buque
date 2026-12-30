package com.vuln.platform.service;

import com.vuln.platform.domain.SystemConfig;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * 站内信提交成功后再发邮件。失败只记日志，不回滚工单和站内信。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MailNotifyService {

    private static final String MASK = "******";

    private final SystemConfigService systemConfigService;

    @Value("${vuln.ui.url:}")
    private String uiUrl;

    public Map<String, Object> view() {
        SystemConfig cfg = systemConfigService.require();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", cfg.isSmtpEnabled());
        m.put("host", cfg.getSmtpHost());
        m.put("port", cfg.getSmtpPort() > 0 ? cfg.getSmtpPort() : 587);
        m.put("username", cfg.getSmtpUsername());
        m.put("from", cfg.getSmtpFrom());
        m.put("starttls", cfg.isSmtpStarttls());
        m.put("passwordSet", cfg.getSmtpPassword() != null && !cfg.getSmtpPassword().isBlank());
        return m;
    }

    @Transactional
    public Map<String, Object> save(Map<String, Object> body) {
        SystemConfig cfg = systemConfigService.require();
        if (body.containsKey("enabled")) {
            cfg.setSmtpEnabled(Boolean.TRUE.equals(body.get("enabled")) || "true".equalsIgnoreCase(String.valueOf(body.get("enabled"))));
        }
        if (body.containsKey("host")) {
            cfg.setSmtpHost(blankToNull(body.get("host")));
        }
        if (body.containsKey("port")) {
            cfg.setSmtpPort(portOf(body.get("port")));
        }
        if (body.containsKey("username")) {
            cfg.setSmtpUsername(blankToNull(body.get("username")));
        }
        if (body.containsKey("from")) {
            cfg.setSmtpFrom(blankToNull(body.get("from")));
        }
        if (body.containsKey("starttls")) {
            cfg.setSmtpStarttls(Boolean.TRUE.equals(body.get("starttls")) || "true".equalsIgnoreCase(String.valueOf(body.get("starttls"))));
        }
        String password = body.get("password") == null ? null : String.valueOf(body.get("password"));
        if (password != null && !password.isBlank() && !MASK.equals(password)) {
            cfg.setSmtpPassword(password);
        }
        systemConfigService.save(cfg);
        return view();
    }

    public void sendTest(String to) {
        String address = blankToNull(to);
        if (address == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写收件邮箱");
        }
        SystemConfig cfg = systemConfigService.require();
        if (!cfg.isSmtpEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "邮件未启用");
        }
        try {
            deliverOne(cfg, address, "补阙邮件试发送", "这是一封试发送邮件。收到即表示邮箱配置可用。");
        } catch (RuntimeException e) {
            String detail = e.getMessage() == null ? "发送失败" : e.getMessage();
            if (detail.length() > 180) {
                detail = detail.substring(0, 180);
            }
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "试发送失败：" + detail);
        }
    }

    public void sendAfterCommit(List<Outbound> messages) {
        if (messages == null || messages.isEmpty()) {
            return;
        }
        List<Outbound> copy = List.copyOf(messages);
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            deliverQuietly(copy);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                deliverQuietly(copy);
            }
        });
    }

    public String withLink(String body, String linkPath) {
        if (linkPath == null || linkPath.isBlank()) {
            return body;
        }
        String base = uiUrl == null ? "" : uiUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String url = linkPath.startsWith("/") && !base.isBlank() ? base + linkPath : linkPath;
        String text = body == null ? "" : body;
        return text.isBlank() ? url : text + "\n" + url;
    }

    private void deliverQuietly(List<Outbound> messages) {
        SystemConfig cfg;
        try {
            cfg = systemConfigService.require();
        } catch (RuntimeException e) {
            log.warn("mail skipped, config missing: {}", e.getMessage());
            return;
        }
        if (!cfg.isSmtpEnabled()) {
            return;
        }
        for (Outbound message : messages) {
            try {
                deliverOne(cfg, message.to(), message.subject(), message.body());
            } catch (RuntimeException e) {
                log.warn("mail to {} failed: {}", message.to(), e.getMessage());
            }
        }
    }

    private void deliverOne(SystemConfig cfg, String to, String subject, String body) {
        String host = cfg.getSmtpHost();
        if (host == null || host.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写邮件主机");
        }
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(host.trim());
        sender.setPort(cfg.getSmtpPort() > 0 ? cfg.getSmtpPort() : 587);
        sender.setDefaultEncoding(StandardCharsets.UTF_8.name());
        if (cfg.getSmtpUsername() != null && !cfg.getSmtpUsername().isBlank()) {
            sender.setUsername(cfg.getSmtpUsername().trim());
            sender.setPassword(cfg.getSmtpPassword() == null ? "" : cfg.getSmtpPassword());
        }
        Properties props = new Properties();
        props.put("mail.smtp.auth", String.valueOf(cfg.getSmtpUsername() != null && !cfg.getSmtpUsername().isBlank()));
        // 465 用 SSL；其余端口在启用 TLS 时走 STARTTLS。
        if (cfg.isSmtpStarttls()) {
            if (sender.getPort() == 465) {
                props.put("mail.smtp.ssl.enable", "true");
            } else {
                props.put("mail.smtp.starttls.enable", "true");
            }
        }
        sender.setJavaMailProperties(props);
        String from = cfg.getSmtpFrom();
        if (from == null || from.isBlank()) {
            from = cfg.getSmtpUsername();
        }
        if (from == null || from.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写发件人");
        }
        try {
            MimeMessage mime = sender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(mime, false, StandardCharsets.UTF_8.name());
            helper.setFrom(from.trim());
            helper.setTo(to.trim());
            helper.setSubject(subject == null || subject.isBlank() ? "补阙通知" : subject);
            helper.setText(body == null ? "" : body, false);
            sender.send(mime);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, e.getMessage() == null ? "发送失败" : e.getMessage());
        }
    }

    private static int portOf(Object raw) {
        if (raw instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(raw).trim());
        } catch (NumberFormatException e) {
            return 587;
        }
    }

    private static String blankToNull(Object raw) {
        if (raw == null) {
            return null;
        }
        String text = String.valueOf(raw).trim();
        return text.isEmpty() ? null : text;
    }

    public record Outbound(String to, String subject, String body) {
    }
}
