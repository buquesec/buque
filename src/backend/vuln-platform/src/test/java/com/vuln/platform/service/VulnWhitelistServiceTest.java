package com.vuln.platform.service;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnWhitelistAttachment;
import com.vuln.platform.domain.VulnWhitelistRule;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.VulnWhitelistAttachmentRepository;
import com.vuln.platform.repository.VulnWhitelistRuleRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.storage.MemoryObjectStore;
import com.vuln.platform.storage.StoredFiles;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnWhitelistServiceTest {

    private static final long MAX_BYTES = 20L * 1024 * 1024;

    @Mock
    private VulnWhitelistRuleRepository ruleRepository;
    @Mock
    private VulnWhitelistAttachmentRepository attachmentRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private AppSystemRepository appSystemRepository;
    @Mock
    private AppSubsystemRepository appSubsystemRepository;
    @Mock
    private ProjectAssetRepository projectAssetRepository;

    @TempDir
    Path tempDir;

    private VulnWhitelistService service;
    private SysUser user;
    private VulnWhitelistRule rule;

    @BeforeEach
    void setUp() {
        StoredFiles storedFiles = new StoredFiles(new MemoryObjectStore(), "", tempDir.toString());
        service = new VulnWhitelistService(ruleRepository, attachmentRepository, vulnerabilityRepository,
                appSystemRepository, appSubsystemRepository, projectAssetRepository, storedFiles);
        user = new SysUser();
        user.setId(3L);
        rule = new VulnWhitelistRule();
        rule.setId(7L);
        rule.setStatus("ACTIVE");
    }

    @ParameterizedTest
    @ValueSource(strings = {"REVOKED", "EXPIRED"})
    void uploadRejectedWhenRuleNotActive(String status) {
        rule.setStatus(status);
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.uploadAttachment(7L, null, user));

        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
        assertEquals("只有生效中的规则可以上传证明材料", ex.getReason());
        verify(attachmentRepository, never()).save(any());
    }

    @Test
    void uploadAcceptsActiveIgnoringCaseThenRequiresFile() {
        rule.setStatus("active");
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.uploadAttachment(7L, null, user));

        assertEquals("请选择文件", ex.getReason());
    }

    @Test
    void uploadRejectsEmptyFile() {
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        MultipartFile file = mock(MultipartFile.class);
        when(file.isEmpty()).thenReturn(true);

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.uploadAttachment(7L, file, user));

        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
        assertEquals("请选择文件", ex.getReason());
        verify(attachmentRepository, never()).save(any());
    }

    @Test
    void uploadRejectsOver20Mb() {
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        MultipartFile file = mock(MultipartFile.class);
        when(file.isEmpty()).thenReturn(false);
        when(file.getSize()).thenReturn(MAX_BYTES + 1);

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.uploadAttachment(7L, file, user));

        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
        assertEquals("单个证明材料不超过 20MB", ex.getReason());
        verify(attachmentRepository, never()).save(any());
    }

    @Test
    void uploadRejectsUnsupportedExtension() {
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        // 刚好 20MB 还要看扩展名，不能当成超限。
        for (String name : List.of("virus.exe", "page.html", "note", "note.", "a.pdf.exe", "script.js", "a.bat")) {
            MultipartFile file = mock(MultipartFile.class);
            when(file.isEmpty()).thenReturn(false);
            when(file.getSize()).thenReturn(MAX_BYTES);
            when(file.getOriginalFilename()).thenReturn(name);
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.uploadAttachment(7L, file, user), name);
            assertEquals("不支持的文件类型", ex.getReason(), name);
            assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
        }
        verify(attachmentRepository, never()).save(any());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pdf", "png", "jpg", "jpeg", "gif", "webp", "doc", "docx",
            "xls", "xlsx", "txt", "log", "zip", "7z", "rar", "PDF"
    })
    void uploadAcceptsAllowedExtension(String ext) throws Exception {
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        byte[] payload = "hi".getBytes(StandardCharsets.UTF_8);
        MockMultipartFile file = new MockMultipartFile("file", "证明." + ext, "application/octet-stream", payload);

        service.uploadAttachment(7L, file, user);

        ArgumentCaptor<VulnWhitelistAttachment> saved = ArgumentCaptor.forClass(VulnWhitelistAttachment.class);
        verify(attachmentRepository).save(saved.capture());
        assertEquals("证明." + ext, saved.getValue().getFileName());
        assertEquals(3L, saved.getValue().getUploadedBy());
        assertEquals(payload.length, saved.getValue().getFileSize());
        String key = saved.getValue().getStorageKey();
        assertTrue(key.endsWith("." + ext.toLowerCase(Locale.ROOT)), key);
        assertArrayEquals(payload, Files.readAllBytes(
                tempDir.resolve("whitelist-attachments").resolve("7").resolve(key)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"REVOKED", "EXPIRED"})
    void deleteRejectedWhenRuleNotActive(String status) throws Exception {
        Path file = writeProof("stored.pdf");
        rule.setStatus(status);
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.deleteAttachment(7L, 11L, user, true));

        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
        assertEquals("只有生效中的规则可以删除证明材料", ex.getReason());
        assertTrue(Files.exists(file));
        verifyNoInteractions(attachmentRepository);
    }

    @Test
    void nonManagerCannotDeleteOthersFile() throws Exception {
        Path file = writeProof("stored.pdf");
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        VulnWhitelistAttachment att = attachment(9L);
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(att));

        for (Long owner : new Long[]{9L, null}) {
            att.setUploadedBy(owner);
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                    () -> service.deleteAttachment(7L, 11L, user, false));
            assertEquals(HttpStatus.FORBIDDEN, ex.getStatusCode());
            assertEquals("只能删除自己上传的证明材料", ex.getReason());
        }
        assertTrue(Files.exists(file));
        verify(attachmentRepository, never()).delete(any());
    }

    @Test
    void managerCanDeleteOthersFile() throws Exception {
        Path file = writeProof("stored.pdf");
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        VulnWhitelistAttachment att = attachment(9L);
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(att));
        when(attachmentRepository.countByWhitelistRuleId(7L)).thenReturn(0L);
        when(ruleRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        service.deleteAttachment(7L, 11L, user, true);

        assertFalse(Files.exists(file));
        verify(attachmentRepository).delete(att);
        assertEquals(0, rule.getAttachmentCount());
    }

    @Test
    void uploaderCanDeleteOwnFileWithoutManage() throws Exception {
        Path file = writeProof("stored.pdf");
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        VulnWhitelistAttachment att = attachment(3L);
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(att));
        when(attachmentRepository.countByWhitelistRuleId(7L)).thenReturn(0L);
        when(ruleRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        service.deleteAttachment(7L, 11L, user, false);

        assertFalse(Files.exists(file));
        verify(attachmentRepository).delete(att);
    }

    @Test
    void readAttachmentDoesNotLoadRule() throws Exception {
        byte[] payload = "证明".getBytes(StandardCharsets.UTF_8);
        writeProof("stored.pdf", payload);
        VulnWhitelistAttachment att = attachment(3L);
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(att));

        assertArrayEquals(payload, service.readAttachment(7L, 11L));
        verify(ruleRepository, never()).findById(any());
    }

    @Test
    void readAttachmentReportsMissingFile() {
        VulnWhitelistAttachment att = attachment(3L);
        att.setStorageKey("missing.pdf");
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(att));

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.readAttachment(7L, 11L));

        assertEquals(HttpStatus.NOT_FOUND, ex.getStatusCode());
        assertEquals("证明材料文件缺失", ex.getReason());
    }

    @Test
    void readAttachmentRejectsUnknownOrMismatchedRow() {
        when(attachmentRepository.findById(11L)).thenReturn(Optional.empty());
        ResponseStatusException missing = assertThrows(ResponseStatusException.class,
                () -> service.readAttachment(7L, 11L));
        assertEquals("证明材料不存在", missing.getReason());

        VulnWhitelistAttachment other = attachment(3L);
        other.setWhitelistRuleId(8L);
        when(attachmentRepository.findById(11L)).thenReturn(Optional.of(other));
        ResponseStatusException mismatched = assertThrows(ResponseStatusException.class,
                () -> service.readAttachment(7L, 11L));
        assertEquals(HttpStatus.NOT_FOUND, mismatched.getStatusCode());
        assertEquals("证明材料不存在", mismatched.getReason());
    }

    @Test
    void revokeDoesNotDeleteAttachments() throws Exception {
        Path file = writeProof("stored.pdf");
        when(ruleRepository.findById(7L)).thenReturn(Optional.of(rule));
        when(ruleRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityRepository.findByWhitelistRuleId(7L)).thenReturn(List.of());

        VulnWhitelistRule revoked = service.revoke(7L, user);

        assertEquals("REVOKED", revoked.getStatus());
        assertEquals(3L, revoked.getRevokedBy());
        assertNotNull(revoked.getRevokedAt());
        assertTrue(Files.exists(file));
        verifyNoInteractions(attachmentRepository);
    }

    @Test
    void expireDueRulesDoesNotDeleteAttachments() throws Exception {
        Path file = writeProof("stored.pdf");
        when(ruleRepository.findExpiredActive(any())).thenReturn(List.of(rule));
        when(ruleRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityRepository.findByWhitelistRuleId(7L)).thenReturn(List.of());

        int n = service.expireDueRules();

        assertEquals(1, n);
        assertEquals("EXPIRED", rule.getStatus());
        assertTrue(Files.exists(file));
        verifyNoInteractions(attachmentRepository);
    }

    private VulnWhitelistAttachment attachment(Long uploadedBy) {
        VulnWhitelistAttachment att = new VulnWhitelistAttachment();
        att.setId(11L);
        att.setWhitelistRuleId(7L);
        att.setUploadedBy(uploadedBy);
        att.setStorageKey("stored.pdf");
        att.setFileName("证明.pdf");
        return att;
    }

    private Path writeProof(String storedName) throws Exception {
        return writeProof(storedName, "proof".getBytes(StandardCharsets.UTF_8));
    }

    private Path writeProof(String storedName, byte[] bytes) throws Exception {
        Path dir = tempDir.resolve("whitelist-attachments").resolve("7");
        Files.createDirectories(dir);
        Path file = dir.resolve(storedName);
        Files.write(file, bytes);
        return file;
    }
}
