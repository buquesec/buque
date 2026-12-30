package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.SystemConfig;
import com.vuln.platform.license.LicenseCrypto;
import com.vuln.platform.repository.SystemConfigRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class SystemConfigService {

    public static final long CONFIG_ID = 1L;
    private static final Set<String> LOGO_EXT = Set.of("png", "jpg", "jpeg", "gif", "webp");
    private static final Set<String> LICENSE_EXT = Set.of("lic", "txt");

    private final SystemConfigRepository systemConfigRepository;
    private final ObjectMapper objectMapper;
    private final com.vuln.platform.storage.StoredFiles storedFiles;
    private final com.vuln.platform.storage.ObjectStoreMigrator objectStoreMigrator;

    @Value("${vuln.storage.dir:./data}")
    private String storageDir;

    @Value("${vuln.license.aes-key:}")
    private String licenseAesKey;

    @Transactional
    public SystemConfig save(SystemConfig cfg) {
        cfg.setUpdatedAt(OffsetDateTime.now());
        return systemConfigRepository.save(cfg);
    }

    @Transactional(readOnly = true)
    public SystemConfig require() {
        return systemConfigRepository.findById(CONFIG_ID)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "系统配置未初始化"));
    }

    public Map<String, Object> toBranding(SystemConfig cfg) {
        String licenseStatus = resolveLicenseStatus(cfg);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productName", cfg.getProductName());
        m.put("productVersion", cfg.getProductVersion());
        m.put("productIntro", cfg.getProductIntro() == null ? "" : cfg.getProductIntro());
        m.put("logoUrl", cfg.getLogoFileName() == null || cfg.getLogoFileName().isBlank()
                ? null
                : "/api/v1/system/branding/logo");
        m.put("licenseStatus", licenseStatus);
        m.put("licenseValid", "ACTIVE".equals(licenseStatus));
        m.put("licenseExpireAt", cfg.getLicenseExpireAt() == null ? null : cfg.getLicenseExpireAt().toString());
        return m;
    }

    @Transactional(readOnly = true)
    public boolean isLicenseValid() {
        return "ACTIVE".equals(resolveLicenseStatus(require()));
    }

    public Map<String, Object> toAdminView(SystemConfig cfg) {
        Map<String, Object> m = new LinkedHashMap<>(toBranding(cfg));
        m.put("hasLogo", cfg.getLogoFileName() != null && !cfg.getLogoFileName().isBlank());
        m.put("licenseOrg", cfg.getLicenseOrg());
        m.put("licenseExpireAt", cfg.getLicenseExpireAt() == null ? null : cfg.getLicenseExpireAt().toString());
        m.put("licenseStatus", resolveLicenseStatus(cfg));
        m.put("licenseUpdatedAt", cfg.getLicenseUpdatedAt());
        m.put("hasLicense", cfg.getLicenseKey() != null && !cfg.getLicenseKey().isBlank());
        m.put("licenseKeyMasked", maskLicense(cfg.getLicenseKey()));
        m.put("updatedAt", cfg.getUpdatedAt());
        m.put("objectStoreOk", storedFiles.reachable());
        m.put("objectStoreMigrateDone", objectStoreMigrator.finished());
        m.put("objectStoreMigrateFailed", objectStoreMigrator.failedCount());
        return m;
    }

    @Transactional
    public SystemConfig updateProduct(String productName, String productVersion, String productIntro) {
        SystemConfig cfg = require();
        if (productName != null && !productName.isBlank()) {
            cfg.setProductName(productName.trim());
        }
        if (productVersion != null && !productVersion.isBlank()) {
            cfg.setProductVersion(productVersion.trim());
        }
        if (productIntro != null) {
            cfg.setProductIntro(productIntro.trim());
        }
        cfg.setUpdatedAt(OffsetDateTime.now());
        return systemConfigRepository.save(cfg);
    }

    @Transactional
    public SystemConfig updateLicense(String licenseKey, String licenseOrg, LocalDate expireAt) {
        if (licenseKey == null || licenseKey.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件中缺少 licenseKey");
        }
        String key = licenseKey.trim();
        if (key.length() < 8) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权码长度不足");
        }
        if (expireAt == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件中缺少到期日 expireAt");
        }
        SystemConfig cfg = require();
        cfg.setLicenseKey(key);
        cfg.setLicenseOrg(licenseOrg == null || licenseOrg.isBlank() ? null : licenseOrg.trim());
        cfg.setLicenseExpireAt(expireAt);
        cfg.setLicenseStatus(expireAt.isBefore(LocalDate.now()) ? "EXPIRED" : "ACTIVE");
        cfg.setLicenseUpdatedAt(OffsetDateTime.now());
        cfg.setUpdatedAt(OffsetDateTime.now());
        return systemConfigRepository.save(cfg);
    }

    /** Import encrypted license file; expireAt/org come from decrypted payload only. */
    @Transactional
    public SystemConfig importLicenseFile(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请上传授权文件");
        }
        if (file.getSize() > 256 * 1024) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权文件不能超过 256KB");
        }
        String original = file.getOriginalFilename() == null ? "license.lic" : file.getOriginalFilename();
        String ext = extension(original);
        if (!LICENSE_EXT.contains(ext)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅支持 .lic / .txt 加密授权文件");
        }
        String wire;
        try {
            wire = new String(file.getBytes(), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无法读取授权文件");
        }
        SecretKey key = LicenseCrypto.keyFromConfig(licenseAesKey);
        String content = LicenseCrypto.decrypt(wire, key);

        String licenseKey;
        String licenseOrg;
        LocalDate expireAt;
        try {
            JsonNode root = objectMapper.readTree(content);
            licenseKey = text(root, "licenseKey", "key", "code");
            licenseOrg = text(root, "licenseOrg", "org", "organization", "company");
            String expireRaw = text(root, "expireAt", "licenseExpireAt", "expiresAt", "expiry");
            if (expireRaw == null || expireRaw.isBlank()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权内容缺少 expireAt（YYYY-MM-DD）");
            }
            try {
                expireAt = LocalDate.parse(expireRaw.trim().substring(0, Math.min(10, expireRaw.trim().length())));
            } catch (DateTimeParseException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "expireAt 格式应为 YYYY-MM-DD");
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权内容解析失败");
        }
        SystemConfig saved = updateLicense(licenseKey, licenseOrg, expireAt);
        try {
            Path dir = licenseDir();
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("current.lic"), wire, StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            // license already applied; file archive is best-effort
        }
        return saved;
    }

    @Transactional
    public SystemConfig uploadLogo(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择 Logo 文件");
        }
        if (file.getSize() > 2 * 1024 * 1024) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Logo 不能超过 2MB");
        }
        String original = file.getOriginalFilename() == null ? "logo.png" : file.getOriginalFilename();
        String ext = extension(original);
        if (!LOGO_EXT.contains(ext)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅支持 png/jpg/gif/webp");
        }
        try {
            String stored = "logo." + ext;
            storedFiles.putNew("logo/" + stored, file.getBytes(), "对象存储不通，Logo 没有换上。");
            for (String other : LOGO_EXT) {
                String name = "logo." + other;
                if (!name.equals(stored)) {
                    storedFiles.delete("logo/" + name);
                }
            }
            SystemConfig cfg = require();
            cfg.setLogoFileName(stored);
            cfg.setUpdatedAt(OffsetDateTime.now());
            return systemConfigRepository.save(cfg);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Logo 保存失败");
        }
    }

    public byte[] readLogoBytes() {
        SystemConfig cfg = require();
        if (cfg.getLogoFileName() == null || cfg.getLogoFileName().isBlank()) {
            return null;
        }
        String name = cfg.getLogoFileName().toLowerCase(Locale.ROOT);
        if (name.endsWith(".svg") || name.contains("..") || name.contains("/") || name.contains("\\")) {
            return null;
        }
        try {
            return storedFiles.read("logo/" + cfg.getLogoFileName(), "暂无 Logo");
        } catch (ResponseStatusException e) {
            return null;
        }
    }

    public String logoContentType() {
        SystemConfig cfg = require();
        String name = cfg.getLogoFileName() == null ? "" : cfg.getLogoFileName().toLowerCase(Locale.ROOT);
        if (name.endsWith(".png")) return "image/png";
        if (name.endsWith(".gif")) return "image/gif";
        if (name.endsWith(".webp")) return "image/webp";
        if (name.endsWith(".jpg") || name.endsWith(".jpeg")) return "image/jpeg";
        return "application/octet-stream";
    }

    private Path licenseDir() {
        return Path.of(storageDir).toAbsolutePath().normalize().resolve("license");
    }

    private static String text(JsonNode root, String... keys) {
        for (String key : keys) {
            JsonNode n = root.get(key);
            if (n != null && !n.isNull()) {
                String v = n.asText();
                if (v != null && !v.isBlank()) {
                    return v.trim();
                }
            }
        }
        return null;
    }

    private static String extension(String name) {
        int i = name.lastIndexOf('.');
        if (i < 0 || i == name.length() - 1) {
            return "png";
        }
        return name.substring(i + 1).toLowerCase(Locale.ROOT);
    }

    private static String resolveLicenseStatus(SystemConfig cfg) {
        if (cfg.getLicenseKey() == null || cfg.getLicenseKey().isBlank()) {
            return "NONE";
        }
        if (cfg.getLicenseExpireAt() != null && cfg.getLicenseExpireAt().isBefore(LocalDate.now())) {
            return "EXPIRED";
        }
        return cfg.getLicenseStatus() == null ? "ACTIVE" : cfg.getLicenseStatus();
    }

    private static String maskLicense(String key) {
        if (key == null || key.isBlank()) {
            return "";
        }
        String k = key.trim();
        if (k.length() <= 8) {
            return "****";
        }
        return k.substring(0, 4) + "****" + k.substring(k.length() - 4);
    }
}
