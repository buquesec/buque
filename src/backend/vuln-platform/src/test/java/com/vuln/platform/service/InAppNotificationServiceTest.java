package com.vuln.platform.service;

import com.vuln.platform.domain.InAppMessage;
import com.vuln.platform.domain.NotificationEvent;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.InAppMessageRepository;
import com.vuln.platform.repository.NotificationEventRepository;
import com.vuln.platform.repository.SysUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class InAppNotificationServiceTest {

    @Mock
    private NotificationEventRepository notificationEventRepository;
    @Mock
    private InAppMessageRepository inAppMessageRepository;
    @Mock
    private SysUserRepository sysUserRepository;
    @Mock
    private MailNotifyService mailNotifyService;

    private InAppNotificationService service;

    @BeforeEach
    void setUp() {
        service = new InAppNotificationService(notificationEventRepository, inAppMessageRepository,
                sysUserRepository, mailNotifyService);
    }

    @Test
    void mailGoesOnlyToActiveUsersWithEmail() {
        NotificationEvent event = event(true);
        when(notificationEventRepository.findById("WORK_ORDER_NEW")).thenReturn(Optional.of(event));
        when(sysUserRepository.findById(2L)).thenReturn(Optional.of(user(2L, "ACTIVE", null)));
        when(sysUserRepository.findById(3L)).thenReturn(Optional.of(user(3L, "ACTIVE", "  ops@example.com  ")));
        when(sysUserRepository.findById(4L)).thenReturn(Optional.of(user(4L, "DISABLED", "off@example.com")));
        when(sysUserRepository.findById(5L)).thenReturn(Optional.of(user(5L, "ACTIVE", "   ")));
        when(mailNotifyService.withLink("正文", "/vuln/1")).thenReturn("正文\nhttp://127.0.0.1:8080/vuln/1");

        // 1 是操作人，skipSelf 时不发站内信也不发邮件。
        service.notifyEvent("WORK_ORDER_NEW", List.of(1L, 2L, 3L, 4L, 5L), 1L, null, Map.of(), "/vuln/1");

        ArgumentCaptor<InAppMessage> messages = ArgumentCaptor.forClass(InAppMessage.class);
        verify(inAppMessageRepository, times(3)).save(messages.capture());
        assertEquals(List.of(2L, 3L, 5L), messages.getAllValues().stream().map(InAppMessage::getUserId).toList());
        InAppMessage kept = messages.getAllValues().get(1);
        assertEquals("标题", kept.getTitle());
        assertEquals("正文", kept.getBody());
        assertEquals("/vuln/1", kept.getLinkPath());

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<MailNotifyService.Outbound>> mails = ArgumentCaptor.forClass(List.class);
        verify(mailNotifyService).sendAfterCommit(mails.capture());
        assertEquals(1, mails.getValue().size());
        assertEquals("ops@example.com", mails.getValue().get(0).to());
        assertEquals("标题", mails.getValue().get(0).subject());
        assertEquals("正文\nhttp://127.0.0.1:8080/vuln/1", mails.getValue().get(0).body());
        verify(mailNotifyService).withLink("正文", "/vuln/1");
    }

    @Test
    void mailLinkFallsBackToWorkOrder() {
        when(notificationEventRepository.findById("WORK_ORDER_NEW")).thenReturn(Optional.of(event(true)));
        when(sysUserRepository.findById(3L)).thenReturn(Optional.of(user(3L, "ACTIVE", "ops@example.com")));
        when(mailNotifyService.withLink("正文", "/work-orders/15"))
                .thenReturn("正文\nhttp://127.0.0.1:8080/work-orders/15");

        service.notifyEvent("WORK_ORDER_NEW", List.of(3L), null, 15L, Map.of());

        verify(mailNotifyService).withLink("正文", "/work-orders/15");
        verify(mailNotifyService).sendAfterCommit(any());
    }

    @Test
    void disabledOrMissingEventDoesNotMail() {
        when(notificationEventRepository.findById("WORK_ORDER_NEW")).thenReturn(Optional.of(event(false)));
        service.notifyEvent("WORK_ORDER_NEW", List.of(3L), null, null, Map.of(), "/vuln/1");

        when(notificationEventRepository.findById("MISSING")).thenReturn(Optional.empty());
        service.notifyEvent("MISSING", List.of(3L), null, null, Map.of(), "/vuln/1");

        service.notifyEvent("WORK_ORDER_NEW", List.of(), null, null, Map.of(), "/vuln/1");

        verifyNoInteractions(mailNotifyService);
        verify(inAppMessageRepository, never()).save(any());
    }

    private static NotificationEvent event(boolean enabled) {
        NotificationEvent event = new NotificationEvent();
        event.setCode("WORK_ORDER_NEW");
        event.setName("新工单");
        event.setEnabled(enabled);
        event.setSkipSelf(true);
        event.setTitleTemplate("标题");
        event.setBodyTemplate("正文");
        return event;
    }

    private static SysUser user(Long id, String status, String email) {
        SysUser user = new SysUser();
        user.setId(id);
        user.setStatus(status);
        user.setEmail(email);
        return user;
    }
}
