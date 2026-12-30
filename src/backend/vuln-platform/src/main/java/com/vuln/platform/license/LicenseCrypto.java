package com.vuln.platform.license;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Encrypted license file format for dedicated issuance tools.
 * <pre>
 * Plaintext: UTF-8 JSON {"licenseKey":"...","licenseOrg":"...","expireAt":"YYYY-MM-DD"}
 * Wire:     VULNLIC1.&lt;Base64URL(IV 12 bytes || ciphertext+tag)&gt;
 * Cipher:   AES-256-GCM
 * </pre>
 */
public final class LicenseCrypto {

    public static final String PREFIX = "VULNLIC1.";
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;

    private LicenseCrypto() {
    }

    public static SecretKey keyFromConfig(String aesKeyBase64OrPassphrase) {
        if (aesKeyBase64OrPassphrase == null || aesKeyBase64OrPassphrase.isBlank()) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "未配置授权解密密钥 vuln.license.aes-key");
        }
        String raw = aesKeyBase64OrPassphrase.trim();
        try {
            byte[] decoded = Base64.getDecoder().decode(raw);
            if (decoded.length == 16 || decoded.length == 24 || decoded.length == 32) {
                return new SecretKeySpec(decoded, "AES");
            }
        } catch (IllegalArgumentException ignored) {
            // treat as passphrase
        }
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(hash, "AES");
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "授权密钥无效");
        }
    }

    /** Encrypt plaintext JSON for issuance tools. */
    public static String encrypt(String plaintextUtf8, SecretKey key) {
        try {
            byte[] iv = new byte[IV_LEN];
            new SecureRandom().nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] cipherBytes = cipher.doFinal(plaintextUtf8.getBytes(StandardCharsets.UTF_8));
            ByteBuffer buf = ByteBuffer.allocate(iv.length + cipherBytes.length);
            buf.put(iv);
            buf.put(cipherBytes);
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(buf.array());
        } catch (Exception e) {
            throw new IllegalStateException("license encrypt failed", e);
        }
    }

    /** Decrypt license file content; rejects plaintext JSON. */
    public static String decrypt(String fileContent, SecretKey key) {
        if (fileContent == null || fileContent.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件为空");
        }
        String content = fileContent.trim().replace("\r", "").replace("\n", "");
        if (!content.startsWith(PREFIX)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件须为加密格式（VULNLIC1.）");
        }
        try {
            byte[] all = Base64.getUrlDecoder().decode(content.substring(PREFIX.length()));
            if (all.length <= IV_LEN + 16) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件损坏");
            }
            byte[] iv = new byte[IV_LEN];
            System.arraycopy(all, 0, iv, 0, IV_LEN);
            byte[] cipherBytes = new byte[all.length - IV_LEN];
            System.arraycopy(all, IV_LEN, cipherBytes, 0, cipherBytes.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] plain = cipher.doFinal(cipherBytes);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件解密失败（密钥不匹配或文件损坏）");
        }
    }
}
