package com.vuln.platform.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ObjectStoreMigratorTest {

    @TempDir
    Path tempDir;

    @Test
    void copiesLocalReportAndKeepsOriginal() throws Exception {
        MemoryObjectStore store = new MemoryObjectStore();
        StoredFiles files = new StoredFiles(store, "http://minio:9000", tempDir.toString());
        Path local = tempDir.resolve("export-reports").resolve("old.xlsx");
        Files.createDirectories(local.getParent());
        byte[] payload = "old-report".getBytes(StandardCharsets.UTF_8);
        Files.write(local, payload);

        ObjectStoreMigrator migrator = new ObjectStoreMigrator(files, store);
        migrator.migrate();

        assertArrayEquals(payload, store.get("export-reports/old.xlsx"));
        assertTrue(Files.isRegularFile(local));
        assertEquals(0, migrator.failedCount());
        assertTrue(migrator.finished());
    }
}
