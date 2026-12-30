package com.vuln.platform.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;

/** 查询密钥用 SHA-256 做查找键。不要用 BCrypt，否则无法按哈希唯一定位。 */
public final class OpenQueryKeyHasher {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int PREFIX_LEN = 10;

    private OpenQueryKeyHasher() {
    }

    public static String newPlainKey() {
        byte[] raw = new byte[24];
        RANDOM.nextBytes(raw);
        return "vq_" + HexFormat.of().formatHex(raw);
    }

    public static String prefixOf(String plainKey) {
        if (plainKey == null || plainKey.isBlank()) {
            return "";
        }
        String trimmed = plainKey.trim();
        return trimmed.length() <= PREFIX_LEN ? trimmed : trimmed.substring(0, PREFIX_LEN);
    }

    public static String sha256Hex(String plainKey) {
        if (plainKey == null) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(plainKey.trim().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
