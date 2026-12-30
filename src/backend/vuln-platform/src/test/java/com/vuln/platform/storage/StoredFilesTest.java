package com.vuln.platform.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StoredFilesTest {

    @TempDir
    Path tempDir;

    @Test
    void putAndReadRemote() {
        MemoryObjectStore store = new MemoryObjectStore();
        StoredFiles files = new StoredFiles(store, "http://minio:9000", tempDir.toString());
        byte[] payload = "report".getBytes(StandardCharsets.UTF_8);

        files.putNew("export-reports/a.xlsx", payload, "对象存储不通，报告没有生成。");

        assertArrayEquals(payload, files.read("export-reports/a.xlsx", "报告文件不存在或已被清理"));
        assertTrue(store.exists("export-reports/a.xlsx"));
        assertFalse(Files.exists(tempDir.resolve("export-reports").resolve("a.xlsx")));
    }

    @Test
    void readFallsBackToLocalAndCopiesWhenStoreUp() throws Exception {
        MemoryObjectStore store = new MemoryObjectStore();
        StoredFiles files = new StoredFiles(store, "http://minio:9000", tempDir.toString());
        Path local = tempDir.resolve("whitelist-attachments").resolve("7").resolve("stored.pdf");
        Files.createDirectories(local.getParent());
        byte[] payload = "proof".getBytes(StandardCharsets.UTF_8);
        Files.write(local, payload);

        assertArrayEquals(payload, files.read("whitelist-attachments/7/stored.pdf", "证明材料文件缺失"));
        assertArrayEquals(payload, store.get("whitelist-attachments/7/stored.pdf"));
    }

    @Test
    void readLocalWhenStoreDown() throws Exception {
        MemoryObjectStore store = new MemoryObjectStore();
        store.setDown(true);
        StoredFiles files = new StoredFiles(store, "http://minio:9000", tempDir.toString());
        Path local = tempDir.resolve("work-order-attachments").resolve("3").resolve("a.pdf");
        Files.createDirectories(local.getParent());
        byte[] payload = "attach".getBytes(StandardCharsets.UTF_8);
        Files.write(local, payload);

        assertArrayEquals(payload, files.read("work-order-attachments/3/a.pdf", "附件文件缺失"));
    }

    @Test
    void putFailsWhenStoreDown() {
        MemoryObjectStore store = new MemoryObjectStore();
        store.setDown(true);
        StoredFiles files = new StoredFiles(store, "http://minio:9000", tempDir.toString());

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> files.putNew("logo/logo.png", new byte[] {1}, "对象存储不通，Logo 没有换上。"));
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, ex.getStatusCode());
        assertEquals("对象存储不通，Logo 没有换上。", ex.getReason());
    }

    @Test
    void rejectsDotDotKey() {
        StoredFiles files = new StoredFiles(new MemoryObjectStore(), "http://minio:9000", tempDir.toString());
        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> files.read("export-reports/../license/current.lic", "报告文件不存在或已被清理"));
        assertEquals("文件路径非法", ex.getReason());
    }
}
