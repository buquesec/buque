package com.vuln.platform.storage;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class S3ObjectStoreTest {

    @Test
    void buildsClientForMinioPathStyle() {
        // 构造客户端时就会校验 path-style，配重了应用起不来。这里不连真实 MinIO。
        assertDoesNotThrow(() -> new S3ObjectStore(
                "http://127.0.0.1:9000", "buque", "test-access", "test-secret", "us-east-1"));
    }
}
