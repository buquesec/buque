package com.vuln.platform.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OpenQueryKeyHasherTest {

    @Test
    void sha256IsStableLookupKey() {
        String plain = "vq_0123456789abcdef";
        String hash = OpenQueryKeyHasher.sha256Hex(plain);
        assertEquals(64, hash.length());
        assertEquals(hash, OpenQueryKeyHasher.sha256Hex(plain));
        assertNotEquals(hash, OpenQueryKeyHasher.sha256Hex(plain + "x"));
        assertTrue(OpenQueryKeyHasher.prefixOf(plain).startsWith("vq_"));
    }
}
