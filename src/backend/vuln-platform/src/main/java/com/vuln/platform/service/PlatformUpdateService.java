package com.vuln.platform.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.PlatformUpdatePack;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.PlatformUpdatePackRepository;
import com.vuln.platform.update.UpdatePackCrypto;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

@Service
@RequiredArgsConstructor
public class PlatformUpdateService {

    public static final String ST_VERIFIED = "VERIFIED";
    public static final String ST_APPLYING = "APPLYING";
    public static final String ST_APPLIED = "APPLIED";
    public static final String ST_FAILED = "FAILED";

    private static final long MAX_ZIP_BYTES = 400L * 1024 * 1024;
    private static final long MAX_UNCOMPRESSED = 1024L * 1024 * 1024;
    private static final int MAX_ENTRIES = 20000;

    private final PlatformUpdatePackRepository repository;
    private final SystemConfigService systemConfigService;
    private final ObjectMapper objectMapper;

    @Value("${vuln.storage.dir:./data}")
    private String storageDir;

    @Value("${vuln.update.hmac-key:}")
    private String hmacKey;

    @Value("${vuln.update.install-root:}")
    private String installRootCfg;

    @Value("${vuln.update.apply-script:}")
    private String applyScriptCfg;

    @Value("${vuln.update.health-url:http://127.0.0.1:8080/actuator/health}")
    private String healthUrl;

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void onReadyReconcile() {
        reconcileApplyResult();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> overview() {
        Map<String, Object> m = new LinkedHashMap<>();
        var cfg = systemConfigService.require();
        m.put("productVersion", cfg.getProductVersion());
        m.put("hmacConfigured", hmacKey != null && !hmacKey.isBlank());
        Path script = resolveApplyScript();
        m.put("applyScript", script == null ? null : script.toString());
        m.put("applyScriptPresent", script != null && Files.isRegularFile(script));
        m.put("installRoot", installRoot().toString());
        m.put("healthUrl", healthUrl);
        m.put("packs", repository.findAllByOrderByCreatedAtDesc().stream().map(this::toView).toList());
        return m;
    }

    @Transactional
    public Map<String, Object> upload(MultipartFile file, SysUser user) {
        if (hmacKey == null || hmacKey.isBlank()) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "未配置更新包验签密钥 vuln.update.hmac-key");
        }
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择更新包 zip");
        }
        String name = file.getOriginalFilename() == null ? "update.zip" : file.getOriginalFilename().trim();
        if (!name.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "更新包须为 .zip");
        }
        if (file.getSize() > MAX_ZIP_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "更新包超过 400MB");
        }

        OffsetDateTime now = OffsetDateTime.now();
        PlatformUpdatePack pack = new PlatformUpdatePack();
        pack.setKind(UpdatePackCrypto.KIND_APP);
        pack.setOriginalFilename(name);
        pack.setToVersion("pending");
        pack.setStatus("UPLOADING");
        pack.setUploadedBy(user == null ? null : user.getId());
        pack.setCreatedAt(now);
        pack.setUpdatedAt(now);
        pack = repository.save(pack);

        Path zipPath = packDir(pack.getId()).resolve("package.zip");
        Path staging = packDir(pack.getId()).resolve("staging");
        try {
            Files.createDirectories(zipPath.getParent());
            try (InputStream in = file.getInputStream()) {
                Files.copy(in, zipPath, StandardCopyOption.REPLACE_EXISTING);
            }
            pack.setSizeBytes(Files.size(zipPath));
            pack.setSha256(UpdatePackCrypto.sha256Hex(zipPath));
            deleteRecursive(staging);
            Files.createDirectories(staging);
            extractZip(zipPath, staging);
            VerifyResult vr = verifyStaging(staging);
            pack.setKind(vr.kind);
            pack.setToVersion(vr.toVersion);
            pack.setFromVersionMin(vr.fromVersionMin);
            pack.setManifest(vr.manifest);
            pack.setJarRelpath(vr.jarRelpath);
            pack.setFrontendRelpath(vr.frontendRelpath);
            pack.setStagingRelpath(rel(staging));
            pack.setVerifyMessage(vr.message);
            pack.setStatus(ST_VERIFIED);
            pack.setUpdatedAt(OffsetDateTime.now());
            return toView(repository.save(pack));
        } catch (ResponseStatusException e) {
            pack.setStatus(ST_FAILED);
            pack.setErrorMessage(e.getReason());
            pack.setUpdatedAt(OffsetDateTime.now());
            repository.save(pack);
            throw e;
        } catch (IOException e) {
            pack.setStatus(ST_FAILED);
            pack.setErrorMessage(e.getMessage());
            pack.setUpdatedAt(OffsetDateTime.now());
            repository.save(pack);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "更新包无法读取: " + e.getMessage());
        }
    }

    @Transactional
    public Map<String, Object> apply(Long id, SysUser user) {
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "请先登录");
        }
        PlatformUpdatePack pack = repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "更新包不存在"));
        if (!ST_VERIFIED.equals(pack.getStatus()) && !ST_FAILED.equals(pack.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅已校验的包可以应用，当前状态: " + pack.getStatus());
        }
        if (pack.getJarRelpath() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "包内没有 backend jar");
        }
        Path staging = abs(pack.getStagingRelpath());
        if (!Files.isDirectory(staging)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "解压目录已丢失，请重新上传");
        }
        Path jar = staging.resolve(pack.getJarRelpath());
        if (!Files.isRegularFile(jar)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "jar 文件丢失，请重新上传");
        }
        Path script = resolveApplyScript();
        if (script == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "未找到 apply-update.ps1，请将脚本放到安装目录 bin 或配置 vuln.update.apply-script");
        }
        Path install = installRoot();
        Path jarTarget = install.resolve("backend").resolve("vuln-platform.jar");
        Path feTarget = install.resolve("frontend").resolve("dist");
        Path rollback = install.resolve("rollback").resolve(safeSeg(currentVersion()) + "-" + System.currentTimeMillis());
        Path resultFile = updatesRoot().resolve("apply-result.json");
        Path requestFile = updatesRoot().resolve("pending-apply.json");
        try {
            Files.createDirectories(install.resolve("bin"));
            Files.copy(script, install.resolve("bin").resolve("apply-update.ps1"), StandardCopyOption.REPLACE_EXISTING);
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("packId", pack.getId());
            req.put("toVersion", pack.getToVersion());
            req.put("fromVersion", currentVersion());
            req.put("jarSource", jar.toAbsolutePath().toString());
            if (pack.getFrontendRelpath() != null) {
                req.put("frontendSource", staging.resolve(pack.getFrontendRelpath()).toAbsolutePath().toString());
            }
            req.put("jarTarget", jarTarget.toAbsolutePath().toString());
            req.put("frontendTarget", feTarget.toAbsolutePath().toString());
            req.put("rollbackDir", rollback.toAbsolutePath().toString());
            req.put("healthUrl", healthUrl);
            req.put("javaHome", javaHome());
            req.put("resultFile", resultFile.toAbsolutePath().toString());
            req.put("listenPort", 8080);
            req.put("springProfiles", "test");
            req.put("storageDir", Path.of(storageDir).toAbsolutePath().toString());
            Files.createDirectories(requestFile.getParent());
            Files.writeString(requestFile, objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(req),
                    StandardCharsets.UTF_8);

            String cmd = "powershell -NoProfile -ExecutionPolicy Bypass -File \""
                    + script.toAbsolutePath()
                    + "\" -RequestFile \"" + requestFile.toAbsolutePath() + "\"";
            pack.setApplyCommand(cmd);
            pack.setStatus(ST_APPLYING);
            pack.setErrorMessage(null);
            pack.setUpdatedAt(OffsetDateTime.now());
            repository.save(pack);

            boolean launched = launchScript(script, requestFile);
            Map<String, Object> view = toView(pack);
            view.put("launched", launched);
            view.put("applyCommand", cmd);
            return view;
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "写入应用指令失败: " + e.getMessage());
        }
    }

    @Transactional
    public void reconcileApplyResult() {
        Path resultFile = updatesRoot().resolve("apply-result.json");
        if (!Files.isRegularFile(resultFile)) {
            return;
        }
        try {
            Map<String, Object> result = objectMapper.readValue(Files.readString(resultFile, StandardCharsets.UTF_8),
                    new TypeReference<>() {
                    });
            Object idObj = result.get("packId");
            if (!(idObj instanceof Number n)) {
                return;
            }
            repository.findById(n.longValue()).ifPresent(pack -> {
                boolean ok = Boolean.TRUE.equals(result.get("ok"));
                pack.setUpdatedAt(OffsetDateTime.now());
                if (ok) {
                    pack.setStatus(ST_APPLIED);
                    pack.setAppliedAt(OffsetDateTime.now());
                    pack.setErrorMessage(null);
                    String ver = str(result.get("toVersion"));
                    if (ver == null) {
                        ver = pack.getToVersion();
                    }
                    systemConfigService.updateProduct(null, ver, null);
                } else {
                    pack.setStatus(ST_FAILED);
                    pack.setErrorMessage(str(result.get("error")));
                }
                repository.save(pack);
            });
            Files.deleteIfExists(resultFile);
        } catch (Exception ignored) {
            // keep file for next boot
        }
    }

    public Map<String, Object> toView(PlatformUpdatePack p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId());
        m.put("kind", p.getKind());
        m.put("originalFilename", p.getOriginalFilename());
        m.put("toVersion", p.getToVersion());
        m.put("fromVersionMin", p.getFromVersionMin());
        m.put("status", p.getStatus());
        m.put("sha256", p.getSha256());
        m.put("sizeBytes", p.getSizeBytes());
        m.put("verifyMessage", p.getVerifyMessage());
        m.put("applyCommand", p.getApplyCommand());
        m.put("errorMessage", p.getErrorMessage());
        m.put("uploadedBy", p.getUploadedBy());
        m.put("appliedAt", p.getAppliedAt());
        m.put("createdAt", p.getCreatedAt());
        m.put("updatedAt", p.getUpdatedAt());
        m.put("hasFrontend", p.getFrontendRelpath() != null);
        m.put("hasJar", p.getJarRelpath() != null);
        m.put("currentVersion", currentVersion());
        return m;
    }

    private VerifyResult verifyStaging(Path staging) throws IOException {
        Path manifestFile = staging.resolve("manifest.json");
        Path sigFile = staging.resolve("signature.hmac");
        if (!Files.isRegularFile(manifestFile) || !Files.isRegularFile(sigFile)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "缺少 manifest.json 或 signature.hmac");
        }
        Map<String, Object> manifest = objectMapper.readValue(Files.readString(manifestFile, StandardCharsets.UTF_8),
                new TypeReference<>() {
                });
        String format = str(manifest.get("format"));
        if (format != null && !UpdatePackCrypto.FORMAT.equals(format)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的更新包格式: " + format);
        }
        String kind = str(manifest.get("kind"));
        if (kind == null) {
            kind = UpdatePackCrypto.KIND_APP;
        }
        if (!UpdatePackCrypto.KIND_APP.equalsIgnoreCase(kind)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "一期仅支持 APP 包，当前 kind=" + kind);
        }
        String toVersion = str(manifest.get("toVersion"));
        if (toVersion == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "manifest 缺少 toVersion");
        }
        if (toVersion.equals(currentVersion())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "目标版本与当前版本相同: " + toVersion);
        }
        String fromMin = str(manifest.get("fromVersionMin"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> files = manifest.get("files") instanceof List<?> list
                ? (List<Map<String, Object>>) (List<?>) list
                : List.of();
        if (files.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "manifest.files 为空");
        }

        Map<String, String> declared = new TreeMap<>();
        for (Map<String, Object> f : files) {
            String p = str(f.get("path"));
            String h = str(f.get("sha256"));
            if (p == null || h == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "files 项须含 path 与 sha256");
            }
            p = p.replace('\\', '/');
            if (!p.startsWith("payload/")) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只允许 payload/ 下的文件: " + p);
            }
            declared.put(p, h.toLowerCase(Locale.ROOT));
        }

        Map<String, String> actual = new TreeMap<>();
        String jarRel = null;
        String feRel = null;
        try (var walk = Files.walk(staging)) {
            for (Path p : walk.filter(Files::isRegularFile).toList()) {
                String rel = staging.relativize(p).toString().replace('\\', '/');
                if ("manifest.json".equals(rel) || "signature.hmac".equals(rel)) {
                    continue;
                }
                if (!rel.startsWith("payload/")) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "含有非法文件: " + rel);
                }
                String hash = UpdatePackCrypto.sha256Hex(p);
                actual.put(rel, hash);
                if (rel.startsWith("payload/backend/") && rel.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                    if (jarRel != null) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "backend 目录只能有一个 jar");
                    }
                    jarRel = rel;
                }
                if (rel.startsWith("payload/frontend/dist/")) {
                    feRel = "payload/frontend/dist";
                }
            }
        }
        if (jarRel == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "缺少 payload/backend/*.jar");
        }
        if (!declared.equals(actual)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "文件清单与实际内容不一致（可能被篡改）");
        }

        String canonical = UpdatePackCrypto.canonical(kind, toVersion, fromMin, actual);
        String expected = UpdatePackCrypto.hmacHex(canonical, hmacKey);
        String given = Files.readString(sigFile, StandardCharsets.UTF_8).trim();
        if (!UpdatePackCrypto.hmacEquals(expected, given)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "HMAC 验签失败，更新包不是本平台签发或密钥不匹配");
        }

        VerifyResult vr = new VerifyResult();
        vr.kind = UpdatePackCrypto.KIND_APP;
        vr.toVersion = toVersion;
        vr.fromVersionMin = fromMin;
        vr.jarRelpath = jarRel;
        vr.frontendRelpath = feRel;
        vr.manifest = manifest;
        vr.message = "验签通过 · " + actual.size() + " 个文件 · jar=" + jarRel
                + (feRel == null ? " · 无前端 dist" : " · 含前端 dist");
        return vr;
    }

    private void extractZip(Path archive, Path dest) throws IOException {
        long uncompressed = 0;
        int count = 0;
        try (ZipFile zip = new ZipFile(archive.toFile())) {
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                count++;
                if (count > MAX_ENTRIES) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "更新包文件过多");
                }
                long size = entry.getSize();
                if (size > 0) {
                    uncompressed += size;
                    if (uncompressed > MAX_UNCOMPRESSED) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "解压后体积超过限制");
                    }
                }
                Path target = safeResolve(dest, entry.getName());
                if (entry.isDirectory()) {
                    Files.createDirectories(target);
                    continue;
                }
                Files.createDirectories(target.getParent());
                try (InputStream in = zip.getInputStream(entry)) {
                    Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    private static Path safeResolve(Path dest, String entryName) throws IOException {
        Path target = dest.resolve(entryName).normalize();
        if (!target.startsWith(dest.normalize())) {
            throw new IOException("非法压缩条目: " + entryName);
        }
        return target;
    }

    private boolean launchScript(Path script, Path requestFile) {
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy", "Bypass",
                    "-File", script.toAbsolutePath().toString(),
                    "-RequestFile", requestFile.toAbsolutePath().toString()
            );
            Path log = updatesRoot().resolve("apply.log");
            Files.createDirectories(log.getParent());
            pb.redirectErrorStream(true);
            pb.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
            pb.start();
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private Path resolveApplyScript() {
        List<Path> candidates = new ArrayList<>();
        if (applyScriptCfg != null && !applyScriptCfg.isBlank()) {
            candidates.add(Path.of(applyScriptCfg.trim()));
        }
        candidates.add(installRoot().resolve("bin").resolve("apply-update.ps1"));
        Path dir = Path.of("").toAbsolutePath();
        for (int i = 0; i < 6 && dir != null; i++) {
            candidates.add(dir.resolve("scripts").resolve("deploy").resolve("apply-update.ps1"));
            dir = dir.getParent();
        }
        for (Path p : candidates) {
            if (p != null && Files.isRegularFile(p)) {
                return p.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private Path installRoot() {
        if (installRootCfg != null && !installRootCfg.isBlank()) {
            return Path.of(installRootCfg.trim()).toAbsolutePath().normalize();
        }
        return Path.of(storageDir).toAbsolutePath().getParent().resolve("app").normalize();
    }

    private Path updatesRoot() {
        return Path.of(storageDir).toAbsolutePath().normalize().resolve("updates");
    }

    private Path packDir(Long id) {
        return updatesRoot().resolve(String.valueOf(id));
    }

    private Path abs(String rel) {
        if (rel == null || rel.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "路径无效");
        }
        Path p = Path.of(rel);
        if (p.isAbsolute()) {
            return p.normalize();
        }
        return Path.of(storageDir).toAbsolutePath().resolve(rel).normalize();
    }

    private String rel(Path p) {
        Path root = Path.of(storageDir).toAbsolutePath().normalize();
        Path n = p.toAbsolutePath().normalize();
        if (n.startsWith(root)) {
            return root.relativize(n).toString().replace('\\', '/');
        }
        return n.toString();
    }

    private String currentVersion() {
        try {
            return systemConfigService.require().getProductVersion();
        } catch (Exception e) {
            return "";
        }
    }

    private static String javaHome() {
        String jh = System.getenv("JAVA_HOME");
        if (jh != null && !jh.isBlank()) {
            return jh;
        }
        return "D:\\dev-tools\\jdk-17";
    }

    private static String safeSeg(String s) {
        if (s == null || s.isBlank()) {
            return "unknown";
        }
        return s.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static void deleteRecursive(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            List<Path> all = walk.sorted((a, b) -> b.getNameCount() - a.getNameCount()).toList();
            for (Path p : all) {
                Files.deleteIfExists(p);
            }
        }
    }

    private static final class VerifyResult {
        String kind;
        String toVersion;
        String fromVersionMin;
        String jarRelpath;
        String frontendRelpath;
        Map<String, Object> manifest;
        String message;
    }
}
