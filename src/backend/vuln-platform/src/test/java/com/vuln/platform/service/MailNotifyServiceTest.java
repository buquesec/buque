package com.vuln.platform.service;

import com.vuln.platform.domain.SystemConfig;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEFAULTS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

@ExtendWith(MockitoExtension.class)
class MailNotifyServiceTest {

    @Mock
    private SystemConfigService systemConfigService;

    private MailNotifyService service;

    @BeforeEach
    void setUp() {
        service = new MailNotifyService(systemConfigService);
    }

    @AfterEach
    void clearTransactionSync() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
    }

    @Test
    void viewOmitsPassword() {
        SystemConfig cfg = new SystemConfig();
        cfg.setSmtpEnabled(true);
        cfg.setSmtpHost("smtp.example.com");
        cfg.setSmtpPort(0);
        cfg.setSmtpUsername("ops");
        cfg.setSmtpFrom("ops@example.com");
        cfg.setSmtpStarttls(true);
        cfg.setSmtpPassword("secret");
        when(systemConfigService.require()).thenReturn(cfg);

        Map<String, Object> view = service.view();

        assertFalse(view.containsKey("password"));
        assertFalse(view.containsValue("secret"));
        assertEquals(true, view.get("passwordSet"));
        assertEquals(587, view.get("port"));
        assertEquals("smtp.example.com", view.get("host"));
        assertEquals("ops", view.get("username"));
        assertEquals("ops@example.com", view.get("from"));
        assertEquals(true, view.get("enabled"));
        assertEquals(true, view.get("starttls"));

        cfg.setSmtpPassword(null);
        assertEquals(false, service.view().get("passwordSet"));
        cfg.setSmtpPassword("");
        assertEquals(false, service.view().get("passwordSet"));
        cfg.setSmtpPassword("   ");
        assertEquals(false, service.view().get("passwordSet"));
    }

    @Test
    void saveKeepsPasswordWhenBlankOrMasked() {
        SystemConfig cfg = new SystemConfig();
        when(systemConfigService.require()).thenReturn(cfg);
        when(systemConfigService.save(any())).thenAnswer(inv -> inv.getArgument(0));

        for (Object incoming : new Object[]{null, "", "   ", "******"}) {
            cfg.setSmtpPassword("old-secret");
            cfg.setSmtpHost(null);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("host", "smtp.example.com");
            body.put("password", incoming);
            Map<String, Object> saved = service.save(body);
            assertEquals("old-secret", cfg.getSmtpPassword(), "incoming=" + incoming);
            assertEquals("smtp.example.com", cfg.getSmtpHost());
            assertFalse(saved.containsKey("password"));
            assertFalse(saved.containsValue("old-secret"));
            assertEquals(true, saved.get("passwordSet"));
        }

        cfg.setSmtpPassword("old-secret");
        Map<String, Object> saved = service.save(Map.of("enabled", true));
        assertEquals("old-secret", cfg.getSmtpPassword());
        assertEquals(true, cfg.isSmtpEnabled());
        assertFalse(saved.containsKey("password"));
    }

    @Test
    void saveReplacesPasswordAndDoesNotEchoIt() {
        SystemConfig cfg = new SystemConfig();
        cfg.setSmtpPassword("old-secret");
        when(systemConfigService.require()).thenReturn(cfg);
        when(systemConfigService.save(any())).thenAnswer(inv -> inv.getArgument(0));

        Map<String, Object> saved = service.save(Map.of("password", "new-secret"));

        assertEquals("new-secret", cfg.getSmtpPassword());
        assertFalse(saved.containsKey("password"));
        assertFalse(saved.containsValue("new-secret"));
        assertEquals(true, saved.get("passwordSet"));
    }

    @Test
    void withLinkAppendsAbsoluteUrl() {
        ReflectionTestUtils.setField(service, "uiUrl", "http://127.0.0.1:8080");
        assertEquals("正文\nhttp://127.0.0.1:8080/work-orders/3",
                service.withLink("正文", "/work-orders/3"));
    }

    @Test
    void withLinkStripsTrailingSlashesOnBase() {
        ReflectionTestUtils.setField(service, "uiUrl", "  http://127.0.0.1:8080///  ");
        assertEquals("正文\nhttp://127.0.0.1:8080/work-orders/3",
                service.withLink("正文", "/work-orders/3"));
    }

    @Test
    void withLinkKeepsPathWhenBaseBlank() {
        assertEquals("正文\n/work-orders/3", service.withLink("正文", "/work-orders/3"));
        ReflectionTestUtils.setField(service, "uiUrl", "   ");
        assertEquals("正文\n/work-orders/3", service.withLink("正文", "/work-orders/3"));
    }

    @Test
    void withLinkReturnsBodyWhenPathBlank() {
        ReflectionTestUtils.setField(service, "uiUrl", "http://127.0.0.1:8080");
        assertEquals("正文", service.withLink("正文", null));
        assertEquals("正文", service.withLink("正文", ""));
        assertEquals("正文", service.withLink("正文", "   "));
    }

    @Test
    void withLinkDoesNotPrefixPathWithoutLeadingSlash() {
        ReflectionTestUtils.setField(service, "uiUrl", "http://127.0.0.1:8080");
        assertEquals("正文\nwork-orders/3", service.withLink("正文", "work-orders/3"));
    }

    @Test
    void withLinkReturnsUrlWhenBodyBlank() {
        ReflectionTestUtils.setField(service, "uiUrl", "http://127.0.0.1:8080/");
        assertEquals("http://127.0.0.1:8080/work-orders/3", service.withLink(null, "/work-orders/3"));
        assertEquals("http://127.0.0.1:8080/work-orders/3", service.withLink("  ", "/work-orders/3"));
    }

    @Test
    void sendAfterCommitIgnoresEmpty() {
        service.sendAfterCommit(null);
        service.sendAfterCommit(List.of());
        verifyNoInteractions(systemConfigService);
    }

    @Test
    void sendAfterCommitSkipsWhenSmtpDisabled() {
        SystemConfig cfg = mock(SystemConfig.class);
        when(cfg.isSmtpEnabled()).thenReturn(false);
        when(systemConfigService.require()).thenReturn(cfg);

        assertFalse(TransactionSynchronizationManager.isSynchronizationActive());
        try (MockedConstruction<JavaMailSenderImpl> senders = mockConstruction(JavaMailSenderImpl.class)) {
            service.sendAfterCommit(List.of(new MailNotifyService.Outbound("a@b.c", "主题", "正文")));
            assertTrue(senders.constructed().isEmpty());
        }
        verify(systemConfigService).require();
        verify(cfg, never()).getSmtpHost();
    }

    @Test
    void sendAfterCommitWaitsUntilAfterCommitThenStillSkipsWhenDisabled() {
        SystemConfig cfg = mock(SystemConfig.class);
        when(cfg.isSmtpEnabled()).thenReturn(false);
        when(systemConfigService.require()).thenReturn(cfg);
        TransactionSynchronizationManager.initSynchronization();
        try (MockedConstruction<JavaMailSenderImpl> senders = mockConstruction(JavaMailSenderImpl.class)) {
            service.sendAfterCommit(List.of(new MailNotifyService.Outbound("a@b.c", "主题", "正文")));
            assertTrue(senders.constructed().isEmpty());
            verify(systemConfigService, never()).require();
            TransactionSynchronizationManager.getSynchronizations().get(0).afterCommit();
            assertTrue(senders.constructed().isEmpty());
            verify(cfg, never()).getSmtpHost();
        } finally {
            clearTransactionSync();
        }
        verify(systemConfigService).require();
    }

    @Test
    void sendFailureIsSwallowed() {
        when(systemConfigService.require()).thenReturn(readyMail());
        AtomicInteger sends = new AtomicInteger();
        try (MockedConstruction<JavaMailSenderImpl> senders = mockingSender(new ArrayList<>(), sends,
                new RuntimeException("connection refused"))) {
            assertDoesNotThrow(() -> service.sendAfterCommit(
                    List.of(new MailNotifyService.Outbound("a@b.c", "主题", "正文"))));
            assertEquals(1, senders.constructed().size());
            assertEquals(1, sends.get());
        }
    }

    @Test
    void sendFailureAfterCommitIsSwallowed() {
        when(systemConfigService.require()).thenReturn(readyMail());
        AtomicInteger sends = new AtomicInteger();
        TransactionSynchronizationManager.initSynchronization();
        try (MockedConstruction<JavaMailSenderImpl> senders = mockingSender(new ArrayList<>(), sends,
                new RuntimeException("connection refused"))) {
            service.sendAfterCommit(List.of(new MailNotifyService.Outbound("a@b.c", "主题", "正文")));
            assertTrue(senders.constructed().isEmpty());
            assertEquals(0, sends.get());
            assertDoesNotThrow(() -> TransactionSynchronizationManager.getSynchronizations().get(0).afterCommit());
            assertEquals(1, senders.constructed().size());
            assertEquals(1, sends.get());
        } finally {
            clearTransactionSync();
        }
    }

    @Test
    void sendTestRejectsMissingRecipient() {
        for (String to : new String[]{null, "", "   "}) {
            ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> service.sendTest(to));
            assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
            assertEquals("请填写收件邮箱", ex.getReason());
        }
        verifyNoInteractions(systemConfigService);
    }

    @Test
    void sendTestRejectsWhenDisabled() {
        SystemConfig cfg = readyMail();
        cfg.setSmtpEnabled(false);
        when(systemConfigService.require()).thenReturn(cfg);
        try (MockedConstruction<JavaMailSenderImpl> senders = mockConstruction(JavaMailSenderImpl.class)) {
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.sendTest("a@b.c"));
            assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
            assertEquals("邮件未启用", ex.getReason());
            assertTrue(senders.constructed().isEmpty());
        }
    }

    @Test
    void sendTestWrapsBlankHostOrFrom() {
        // 未启用、没收件人在 sendTest 里直接返回 400。主机和发件人是 deliverOne 抛出后再包成试发送失败。
        SystemConfig cfg = readyMail();
        cfg.setSmtpHost("  ");
        when(systemConfigService.require()).thenReturn(cfg);
        try (MockedConstruction<JavaMailSenderImpl> senders = mockConstruction(JavaMailSenderImpl.class)) {
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.sendTest("a@b.c"));
            assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
            assertTrue(ex.getReason().contains("试发送失败"));
            assertTrue(ex.getReason().contains("请填写邮件主机"));
            assertTrue(senders.constructed().isEmpty());
        }

        cfg.setSmtpHost("smtp.example.com");
        cfg.setSmtpFrom("  ");
        cfg.setSmtpUsername(null);
        AtomicInteger sends = new AtomicInteger();
        try (MockedConstruction<JavaMailSenderImpl> senders = mockingSender(new ArrayList<>(), sends, null)) {
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.sendTest("a@b.c"));
            assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
            assertTrue(ex.getReason().contains("试发送失败"));
            assertTrue(ex.getReason().contains("请填写发件人"));
            assertEquals(0, sends.get());
            assertEquals(1, senders.constructed().size());
        }
    }

    @Test
    void sendTestFailureReturnsReason() {
        when(systemConfigService.require()).thenReturn(readyMail());
        AtomicInteger sends = new AtomicInteger();
        try (MockedConstruction<JavaMailSenderImpl> ignored = mockingSender(new ArrayList<>(), sends,
                new RuntimeException("connection refused"))) {
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.sendTest("a@b.c"));
            assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
            String text = ex.getReason() != null ? ex.getReason() : String.valueOf(ex.getMessage());
            assertTrue(text.contains("试发送失败"), text);
            assertTrue(text.contains("connection refused"), text);
            assertEquals(1, sends.get());
        }
    }

    @Test
    void tlsModeFollowsPort() {
        SystemConfig cfg = readyMail();
        when(systemConfigService.require()).thenReturn(cfg);

        // 465 且启用 TLS 用 SSL；其余端口用 STARTTLS。关掉 TLS 则两者都不写。
        cfg.setSmtpPort(465);
        cfg.setSmtpStarttls(true);
        Properties ssl = captureProps();
        assertEquals("true", ssl.getProperty("mail.smtp.ssl.enable"));
        assertNull(ssl.getProperty("mail.smtp.starttls.enable"));

        cfg.setSmtpPort(587);
        Properties starttls = captureProps();
        assertEquals("true", starttls.getProperty("mail.smtp.starttls.enable"));
        assertNull(starttls.getProperty("mail.smtp.ssl.enable"));
        assertEquals("false", starttls.getProperty("mail.smtp.auth"));

        cfg.setSmtpPort(25);
        Properties port25 = captureProps();
        assertEquals("true", port25.getProperty("mail.smtp.starttls.enable"));
        assertNull(port25.getProperty("mail.smtp.ssl.enable"));

        cfg.setSmtpPort(465);
        cfg.setSmtpStarttls(false);
        Properties plain = captureProps();
        assertNull(plain.getProperty("mail.smtp.ssl.enable"));
        assertNull(plain.getProperty("mail.smtp.starttls.enable"));
    }

    private Properties captureProps() {
        List<Properties> captured = new ArrayList<>();
        AtomicInteger sends = new AtomicInteger();
        try (MockedConstruction<JavaMailSenderImpl> ignored = mockingSender(captured, sends, null)) {
            service.sendTest("ops@example.com");
        }
        assertEquals(1, captured.size());
        assertEquals(1, sends.get());
        return captured.get(0);
    }

    private static SystemConfig readyMail() {
        SystemConfig cfg = new SystemConfig();
        cfg.setSmtpEnabled(true);
        cfg.setSmtpHost("smtp.example.com");
        cfg.setSmtpPort(587);
        cfg.setSmtpStarttls(true);
        cfg.setSmtpFrom("ops@example.com");
        return cfg;
    }

    /**
     * 替换真实发信器，避免连 SMTP。端口和会话属性从生产代码写进来的值上读。
     */
    private static MockedConstruction<JavaMailSenderImpl> mockingSender(List<Properties> captured,
                                                                        AtomicInteger sends,
                                                                        RuntimeException sendError) {
        AtomicInteger port = new AtomicInteger();
        return mockConstruction(JavaMailSenderImpl.class, withSettings().defaultAnswer(invocation -> {
            String name = invocation.getMethod().getName();
            if ("setPort".equals(name)) {
                port.set(invocation.getArgument(0));
                return null;
            }
            if ("getPort".equals(name)) {
                return port.get();
            }
            if ("setJavaMailProperties".equals(name)) {
                captured.add(invocation.getArgument(0));
                return null;
            }
            if ("createMimeMessage".equals(name)) {
                return mock(MimeMessage.class);
            }
            if ("send".equals(name)) {
                sends.incrementAndGet();
                if (sendError != null) {
                    throw sendError;
                }
                return null;
            }
            return RETURNS_DEFAULTS.answer(invocation);
        }), (mock, context) -> {
        });
    }
}
