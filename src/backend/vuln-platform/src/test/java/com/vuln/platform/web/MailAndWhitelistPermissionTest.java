package com.vuln.platform.web;

import com.vuln.platform.domain.Role;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.UserRole;
import com.vuln.platform.domain.VulnWhitelistAttachment;
import com.vuln.platform.repository.RoleRepository;
import com.vuln.platform.repository.UserRoleRepository;
import com.vuln.platform.service.InAppNotificationService;
import com.vuln.platform.service.MailNotifyService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.NotificationEventService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.RoleConfigService;
import com.vuln.platform.service.VulnWhitelistService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 菜单码用 RoleConfigService 的返回值代替查库。403 文案来自 MenuPermissionService。
 */
@ExtendWith(MockitoExtension.class)
class MailAndWhitelistPermissionTest {

    private static final String WRITE_DENIED =
            "无操作权限，请在「角色权限」中勾选：vuln.whitelist.manage / vuln.detail.whitelist / vuln.list.whitelist";
    private static final String MAIL_EDIT_DENIED = "无操作权限，请在「角色权限」中勾选：system.notifications.edit";

    @Mock
    private VulnWhitelistService whitelistService;
    @Mock
    private UserRoleRepository userRoleRepository;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private RoleConfigService roleConfigService;
    @Mock
    private MailNotifyService mailNotifyService;
    @Mock
    private NotificationEventService notificationEventService;
    @Mock
    private InAppNotificationService inAppNotificationService;
    @Mock
    private OpLogService opLogService;

    private final AtomicReference<List<String>> menus = new AtomicReference<>(List.of());
    private SysUser user;
    private MockHttpServletRequest request;
    private MultipartFile file;
    private VulnWhitelistController whitelistController;
    private NotificationController mailController;

    @BeforeEach
    void setUp() {
        user = new SysUser();
        user.setId(3L);
        request = new MockHttpServletRequest();
        file = mock(MultipartFile.class);
        when(roleConfigService.resolveMenusForUser(3L)).thenAnswer(inv -> menus.get());
        CurrentUserResolver users = mock(CurrentUserResolver.class);
        when(users.resolve(any())).thenReturn(user);
        MenuPermissionService permissions = new MenuPermissionService(userRoleRepository, roleRepository, roleConfigService);
        whitelistController = new VulnWhitelistController(whitelistService, users, permissions);
        mailController = new NotificationController(users, permissions, notificationEventService,
                inAppNotificationService, mailNotifyService, opLogService);
    }

    @Test
    void writeCodesCanUploadAndOnlyManageDeletesAnyFile() {
        when(whitelistService.uploadAttachment(eq(7L), any(), eq(user))).thenReturn(Map.of("ok", true));
        for (String code : List.of("vuln.whitelist.manage", "vuln.detail.whitelist", "vuln.list.whitelist")) {
            menus.set(List.of(code));
            whitelistController.uploadAttachment(7L, file, request);
            whitelistController.deleteAttachment(7L, 11L, request);
        }
        verify(whitelistService, times(3)).uploadAttachment(eq(7L), any(), eq(user));
        verify(whitelistService).deleteAttachment(7L, 11L, user, true);
        verify(whitelistService, times(2)).deleteAttachment(7L, 11L, user, false);
    }

    @Test
    void viewCanDownloadButCannotUploadOrDelete() {
        menus.set(List.of("vuln.whitelist.view"));
        byte[] payload = "证明".getBytes(StandardCharsets.UTF_8);
        when(whitelistService.readAttachment(7L, 11L)).thenReturn(payload);
        VulnWhitelistAttachment att = new VulnWhitelistAttachment();
        att.setFileName("证明.pdf");
        when(whitelistService.requireAttachment(7L, 11L)).thenReturn(att);

        var body = whitelistController.downloadAttachment(7L, 11L, request);

        assertArrayEquals(payload, body.getBody());
        String disposition = body.getHeaders().getFirst("Content-Disposition");
        assertTrue(disposition != null && disposition.contains("filename*=UTF-8''"));
        assertTrue(disposition.contains("%E8%AF%81%E6%98%8E.pdf"));

        ResponseStatusException upload = assertThrows(ResponseStatusException.class,
                () -> whitelistController.uploadAttachment(7L, file, request));
        ResponseStatusException delete = assertThrows(ResponseStatusException.class,
                () -> whitelistController.deleteAttachment(7L, 11L, request));
        assertEquals(HttpStatus.FORBIDDEN, upload.getStatusCode());
        assertEquals(WRITE_DENIED, upload.getReason());
        assertEquals(WRITE_DENIED, delete.getReason());
        verify(whitelistService, never()).uploadAttachment(any(), any(), any());
        verify(whitelistService, never()).deleteAttachment(any(), any(), any(), anyBoolean());
    }

    @Test
    void noWhitelistCodeCannotDownload() {
        menus.set(List.of());
        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> whitelistController.downloadAttachment(7L, 11L, request));
        assertEquals(HttpStatus.FORBIDDEN, ex.getStatusCode());
        assertTrue(ex.getReason().contains("vuln.whitelist.view"));
        verifyNoInteractions(whitelistService);
    }

    @Test
    void platformAdminCanUploadAndDeleteAnyWithoutMenuCode() {
        menus.set(List.of());
        UserRole link = new UserRole();
        link.setUserId(3L);
        link.setRoleId(9L);
        when(userRoleRepository.findByUserId(3L)).thenReturn(List.of(link));
        Role role = new Role();
        role.setCode("PLATFORM_ADMIN");
        when(roleRepository.findAllById(any())).thenReturn(List.of(role));
        when(whitelistService.uploadAttachment(eq(7L), any(), eq(user))).thenReturn(Map.of("ok", true));

        whitelistController.uploadAttachment(7L, file, request);
        whitelistController.deleteAttachment(7L, 11L, request);

        verify(whitelistService).uploadAttachment(eq(7L), any(), eq(user));
        verify(whitelistService).deleteAttachment(7L, 11L, user, true);
    }

    @Test
    void otherRoleWithoutCodesCannotUpload() {
        menus.set(List.of());
        UserRole link = new UserRole();
        link.setRoleId(9L);
        when(userRoleRepository.findByUserId(3L)).thenReturn(List.of(link));
        Role role = new Role();
        role.setCode("SEC_OPS");
        when(roleRepository.findAllById(any())).thenReturn(List.of(role));

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> whitelistController.uploadAttachment(7L, file, request));

        assertEquals(WRITE_DENIED, ex.getReason());
        verify(whitelistService, never()).uploadAttachment(any(), any(), any());
    }

    @Test
    void notificationViewCanReadMailButNotChange() {
        menus.set(List.of("system.notifications"));
        when(mailNotifyService.view()).thenReturn(Map.of("passwordSet", true, "enabled", false));

        Map<String, Object> view = mailController.mail(request);

        assertEquals(true, view.get("passwordSet"));
        assertFalse(view.containsKey("password"));
        ResponseStatusException save = assertThrows(ResponseStatusException.class,
                () -> mailController.saveMail(Map.of("password", "x"), request));
        ResponseStatusException test = assertThrows(ResponseStatusException.class,
                () -> mailController.testMail(Map.of("to", "a@b.c"), request));
        assertEquals(MAIL_EDIT_DENIED, save.getReason());
        assertEquals(MAIL_EDIT_DENIED, test.getReason());
        verify(mailNotifyService, never()).save(any());
        verify(mailNotifyService, never()).sendTest(any());
    }

    @Test
    void notificationEditCanSaveAndSendTest() {
        menus.set(List.of("system.notifications.edit"));
        when(mailNotifyService.view()).thenReturn(Map.of("passwordSet", false));
        when(mailNotifyService.save(any())).thenReturn(Map.of("enabled", true, "host", "smtp.example.com"));

        assertFalse(mailController.mail(request).containsKey("password"));
        mailController.saveMail(Map.of("password", ""), request);
        mailController.testMail(Map.of("to", "a@b.c"), request);

        verify(mailNotifyService).save(any());
        verify(mailNotifyService).sendTest("a@b.c");
    }

    @Test
    void noNotificationCodeCannotViewMail() {
        menus.set(List.of());
        ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> mailController.mail(request));
        assertEquals(HttpStatus.FORBIDDEN, ex.getStatusCode());
        assertTrue(ex.getReason().contains("system.notifications"));
        assertTrue(ex.getReason().contains("system.notifications.edit"));
        verifyNoInteractions(mailNotifyService);
    }
}
