package com.vuln.platform.update;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * APP 更新包 HMAC：对规范化清单做 HMAC-SHA256，与 zip 内 signature.hmac 对照。
 */
public final class UpdatePackCrypto {

    public static final String FORMAT = "VULNUPD1";
    public static final String KIND_APP = "APP";

    private UpdatePackCrypto() {
    }

    public static String sha256Hex(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) {
                    md.update(buf, 0, n);
                }
            }
            return toHex(md.digest());
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无法计算文件摘要: " + file.getFileName());
        }
    }

    public static String canonical(String kind, String toVersion, String fromVersionMin,
                                   Map<String, String> pathToSha256) {
        TreeMap<String, String> sorted = new TreeMap<>();
        if (pathToSha256 != null) {
            pathToSha256.forEach((k, v) -> {
                if (k != null && v != null) {
                    sorted.put(k.replace('\\', '/'), v.toLowerCase(Locale.ROOT));
                }
            });
        }
        List<String> lines = new ArrayList<>();
        lines.add(FORMAT);
        lines.add("kind=" + nvl(kind));
        lines.add("toVersion=" + nvl(toVersion));
        lines.add("fromVersionMin=" + nvl(fromVersionMin));
        sorted.forEach((p, h) -> lines.add(p + "=" + h));
        return String.join("\n", lines) + "\n";
    }

    public static String hmacHex(String canonical, String key) {
        if (key == null || key.isBlank()) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "未配置更新包验签密钥 vuln.update.hmac-key");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return toHex(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "HMAC 计算失败");
        }
    }

    public static boolean hmacEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        byte[] x = a.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] y = b.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        if (x.length != y.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < x.length; i++) {
            diff |= x[i] ^ y[i];
        }
        return diff == 0;
    }

    private static String nvl(String s) {
        return s == null ? "" : s.trim();
    }

    private static String toHex(byte[] raw) {
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (byte b : raw) {
            sb.append(String.format(Locale.ROOT, "%02x", b));
        }
        return sb.toString();
    }
}
