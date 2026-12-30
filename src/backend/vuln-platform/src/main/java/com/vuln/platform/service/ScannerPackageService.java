package com.vuln.platform.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 平台内置 Sonar Scanner 客户端包（全局一份）。支持本机下载，也可由平台解压后代跑扫描。
 */
@Service
@RequiredArgsConstructor
public class ScannerPackageService {

    private static final Set<String> ALLOWED_EXT = Set.of("zip", "gz", "tgz");
    private static final long MAX_BYTES = 200L * 1024 * 1024;
    private static final String STORED_NAME = "package.bin";
    private static final String META_NAME = "meta.json";
    private static final String STAMP_NAME = ".package-stamp";
    private static final String KIND = "sonar-scanner";

    private final ObjectMapper objectMapper;

    @Value("${vuln.storage.dir:./data}")
    private String storageDir;

    /** 可选：直接使用本机已解压的 sonar-scanner 根目录（含 bin/），跳过 zip 解压 */
    @Value("${vuln.sonar.scanner-home:}")
    private String externalScannerHome;

    public Map<String, Object> info() {
        Map<String, Object> meta = readMeta();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", KIND);
        out.put("scope", "builtin");
        boolean present = Files.isRegularFile(packagePath());
        out.put("present", present);
        out.put("originalFileName", meta.get("packageFileName"));
        out.put("version", meta.get("version"));
        out.put("notes", meta.get("notes"));
        out.put("sizeBytes", meta.get("sizeBytes"));
        out.put("uploadedAt", meta.get("uploadedAt"));
        if (present) {
            try {
                out.put("sizeBytes", Files.size(packagePath()));
            } catch (IOException ignored) {
            }
        }
        out.put("runtimeReady", Files.isDirectory(runtimeDir()) && findScannerHome(runtimeDir()) != null);
        return out;
    }

    public boolean packagePresent() {
        return Files.isRegularFile(packagePath());
    }

    /** 是否已具备可执行 Scanner（上传包或本机 scanner-home） */
    public boolean scannerAvailable() {
        if (resolveExternalScannerHome() != null) {
            return true;
        }
        return packagePresent();
    }

    /**
     * 解压安装包到 {@code scanners/builtin/sonar/runtime}（包更新时重新解压），返回 Scanner 根目录（含 bin/）。
     * 优先使用配置的本机 Scanner；已就绪的 runtime 可直接复用。
     */
    public synchronized Path ensureScannerHome() {
        Path external = resolveExternalScannerHome();
        if (external != null) {
            return external;
        }
        if (!Files.isRegularFile(packagePath())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "尚未上传平台内置 Scanner 安装包，请先在「集成配置」上传，或通过 VULN_SONAR_SCANNER_HOME 指定本机 Scanner");
        }
        Path runtime = runtimeDir();
        Path stampFile = runtime.resolve(STAMP_NAME);
        try {
            String stamp = Files.getLastModifiedTime(packagePath()).toMillis() + ":" + Files.size(packagePath());
            if (Files.isRegularFile(stampFile) && stamp.equals(Files.readString(stampFile).trim())) {
                Path home = findScannerHome(runtime);
                if (home != null) {
                    finishUnixScanner(home);
                    return home;
                }
            }
            // 半截解压也可能已有可用 home，尽量复用，避免 Windows 覆盖 JRE DLL 失败
            Path existing = findScannerHome(runtime);
            if (existing != null && Files.isRegularFile(existing.resolve("bin").resolve("sonar-scanner.bat"))) {
                Files.createDirectories(runtime);
                Files.writeString(stampFile, stamp);
                finishUnixScanner(existing);
                return existing;
            }

            Path staging = runtimeDir().resolveSibling("runtime-staging-" + System.currentTimeMillis());
            deleteRecursive(staging);
            Files.createDirectories(staging);
            try {
                extractPackage(packagePath(), metaFileNameHint(), staging);
                Path stagedHome = findScannerHome(staging);
                if (stagedHome == null) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "Scanner 安装包解压后未找到 bin/sonar-scanner，请确认上传的是官方 sonar-scanner-cli 包");
                }
                deleteRecursive(runtime);
                Files.move(staging, runtime, StandardCopyOption.REPLACE_EXISTING);
                Files.writeString(runtime.resolve(STAMP_NAME), stamp);
                Path home = findScannerHome(runtime);
                if (home == null) {
                    throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Scanner runtime 切换失败");
                }
                finishUnixScanner(home);
                return home;
            } finally {
                deleteRecursive(staging);
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Scanner 安装包解压失败: " + e.getMessage());
        }
    }

    private Path resolveExternalScannerHome() {
        if (externalScannerHome == null || externalScannerHome.isBlank()) {
            return null;
        }
        Path p = Path.of(externalScannerHome.trim()).toAbsolutePath().normalize();
        if (isScannerHome(p)) {
            return p;
        }
        return null;
    }

    private static boolean isScannerHome(Path p) {
        return p != null && Files.isDirectory(p)
                && (Files.isRegularFile(p.resolve("bin").resolve("sonar-scanner.bat"))
                || Files.isRegularFile(p.resolve("bin").resolve("sonar-scanner")));
    }

    private String metaFileNameHint() {
        Object name = readMeta().get("packageFileName");
        return name == null ? "sonar-scanner.zip" : String.valueOf(name);
    }

    private void extractPackage(Path archive, String originalName, Path dest) throws IOException {
        String lower = originalName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz") || lower.endsWith(".gz")) {
            extractTarGz(archive, dest);
            return;
        }
        extractZip(archive, dest);
    }

    /**
     * Zip 解压不会保留 Unix 执行位。Alpine 镜像也跑不了安装包自带的 glibc JRE，
     * 这时改用容器里的 Java。
     */
    private static void finishUnixScanner(Path home) throws IOException {
        if (home == null || isWindows()) {
            return;
        }
        markBinExecutables(home);
        if (Files.isRegularFile(Path.of("/etc/alpine-release"))) {
            disableEmbeddedJre(home);
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static void markBinExecutables(Path home) throws IOException {
        List<Path> bins = new ArrayList<>();
        collectRegularFiles(home.resolve("bin"), bins);
        collectRegularFiles(home.resolve("jre").resolve("bin"), bins);
        Path jspawn = home.resolve("jre").resolve("lib").resolve("jspawnhelper");
        if (Files.isRegularFile(jspawn)) {
            bins.add(jspawn);
        }
        for (Path file : bins) {
            String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
            if (name.endsWith(".bat") || name.endsWith(".cmd") || name.endsWith(".dll")) {
                continue;
            }
            try {
                var perms = new HashSet<>(Files.getPosixFilePermissions(file));
                perms.add(PosixFilePermission.OWNER_EXECUTE);
                perms.add(PosixFilePermission.GROUP_EXECUTE);
                perms.add(PosixFilePermission.OTHERS_EXECUTE);
                Files.setPosixFilePermissions(file, perms);
            } catch (UnsupportedOperationException ignored) {
                return;
            }
        }
    }

    private static void collectRegularFiles(Path dir, List<Path> out) throws IOException {
        if (!Files.isDirectory(dir)) {
            return;
        }
        try (var stream = Files.list(dir)) {
            for (Path file : (Iterable<Path>) stream::iterator) {
                if (Files.isRegularFile(file)) {
                    out.add(file);
                }
            }
        }
    }

    private static void disableEmbeddedJre(Path home) throws IOException {
        Path bin = home.resolve("bin");
        if (!Files.isDirectory(bin)) {
            return;
        }
        try (var stream = Files.list(bin)) {
            for (Path script : (Iterable<Path>) stream::iterator) {
                String name = script.getFileName().toString();
                if (!name.startsWith("sonar-scanner") || name.endsWith(".bat")) {
                    continue;
                }
                String text = Files.readString(script);
                String updated = text.replace("use_embedded_jre=true", "use_embedded_jre=false");
                if (!updated.equals(text)) {
                    Files.writeString(script, updated);
                }
            }
        }
    }

    private static void extractZip(Path archive, Path dest) throws IOException {
        // Windows 上 ZipFile 比 ZipInputStream 更稳（尤其含 JRE 的大包）
        try {
            java.util.zip.ZipFile zip = new java.util.zip.ZipFile(archive.toFile());
            try (zip) {
                var entries = zip.entries();
                while (entries.hasMoreElements()) {
                    java.util.zip.ZipEntry entry = entries.nextElement();
                    Path target = safeResolve(dest, entry.getName());
                    if (entry.isDirectory()) {
                        Files.createDirectories(target);
                        continue;
                    }
                    Files.createDirectories(target.getParent());
                    // 先写临时文件再替换，降低 DLL 占用导致的失败
                    Path tmp = target.resolveSibling(target.getFileName().toString() + ".extracting");
                    try (InputStream in = zip.getInputStream(entry)) {
                        Files.copy(in, tmp, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try {
                        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    } catch (IOException atomicFail) {
                        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            }
            return;
        } catch (IOException primary) {
            // 回退系统 tar（Windows 10+ 自带）
            try {
                extractWithSystemTar(archive, dest);
            } catch (IOException secondary) {
                primary.addSuppressed(secondary);
                throw primary;
            }
        }
    }

    private static void extractWithSystemTar(Path archive, Path dest) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(
                "tar", "-xf", archive.toAbsolutePath().toString(), "-C", dest.toAbsolutePath().toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        int code;
        try {
            code = p.waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("解压被中断", e);
        }
        if (code != 0) {
            throw new IOException("tar 解压失败: " + out);
        }
    }

    private static void extractTarGz(Path archive, Path dest) throws IOException {
        extractWithSystemTar(archive, dest);
    }

    private static Path safeResolve(Path dest, String entryName) throws IOException {
        Path target = dest.resolve(entryName).normalize();
        if (!target.startsWith(dest.normalize())) {
            throw new IOException("非法压缩条目: " + entryName);
        }
        return target;
    }

    static Path findScannerHome(Path runtime) {
        if (runtime == null || !Files.isDirectory(runtime)) {
            return null;
        }
        try (var stream = Files.walk(runtime, 4)) {
            return stream
                    .filter(Files::isDirectory)
                    .filter(p -> Files.isRegularFile(p.resolve("bin").resolve("sonar-scanner"))
                            || Files.isRegularFile(p.resolve("bin").resolve("sonar-scanner.bat")))
                    .findFirst()
                    .orElse(null);
        } catch (IOException e) {
            return null;
        }
    }

    private static void deleteRecursive(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        }
    }

    Path runtimeDir() {
        return builtinDir().resolve("runtime");
    }

    public Path storageRoot() {
        return Path.of(storageDir).toAbsolutePath().normalize();
    }

    public Map<String, Object> upload(MultipartFile file, String version, String notes) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择 Scanner 安装包文件");
        }
        if (file.getSize() > MAX_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "安装包不能超过 200MB");
        }
        String original = file.getOriginalFilename() == null ? "sonar-scanner.zip" : file.getOriginalFilename();
        String ext = extension(original);
        if (!ALLOWED_EXT.contains(ext)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅支持 zip / tar.gz（.gz/.tgz）安装包");
        }
        Path dir = builtinDir();
        try {
            Files.createDirectories(dir);
            Path target = dir.resolve(STORED_NAME);
            try (InputStream in = file.getInputStream()) {
                Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
            }
            Map<String, Object> meta = readMeta();
            meta.put("packageFileName", sanitizeFileName(original));
            meta.put("storedName", STORED_NAME);
            meta.put("sizeBytes", Files.size(target));
            meta.put("uploadedAt", OffsetDateTime.now().toString());
            if (version != null && !version.isBlank()) {
                meta.put("version", version.trim());
            } else if (meta.get("version") == null) {
                String guessed = guessVersion(original);
                if (guessed != null) {
                    meta.put("version", guessed);
                }
            }
            if (notes != null) {
                String n = notes.trim();
                if (n.isEmpty()) {
                    meta.remove("notes");
                } else {
                    meta.put("notes", n);
                }
            }
            writeMeta(meta);
            return info();
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Scanner 安装包保存失败");
        }
    }

    public Map<String, Object> updateMeta(String version, String notes) {
        Map<String, Object> meta = readMeta();
        if (version != null) {
            if (version.isBlank()) {
                meta.remove("version");
            } else {
                meta.put("version", version.trim());
            }
        }
        if (notes != null) {
            if (notes.isBlank()) {
                meta.remove("notes");
            } else {
                meta.put("notes", notes.trim());
            }
        }
        writeMeta(meta);
        return info();
    }

    public void delete() {
        try {
            Files.deleteIfExists(packagePath());
            Files.deleteIfExists(metaPath());
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "删除安装包失败");
        }
    }

    public Resource loadResource() {
        Path path = packagePath();
        if (!Files.isRegularFile(path)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "尚未上传平台内置 Scanner 安装包");
        }
        return new FileSystemResource(path);
    }

    public String downloadFileName() {
        Object name = readMeta().get("packageFileName");
        if (name != null && !String.valueOf(name).isBlank()) {
            return sanitizeFileName(String.valueOf(name));
        }
        return "sonar-scanner.zip";
    }

    private Map<String, Object> readMeta() {
        Path path = metaPath();
        if (!Files.isRegularFile(path)) {
            return new LinkedHashMap<>();
        }
        try {
            return objectMapper.readValue(path.toFile(), new TypeReference<>() {
            });
        } catch (IOException e) {
            return new LinkedHashMap<>();
        }
    }

    private void writeMeta(Map<String, Object> meta) {
        try {
            Files.createDirectories(builtinDir());
            objectMapper.writerWithDefaultPrettyPrinter().writeValue(metaPath().toFile(), meta);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Scanner 元数据保存失败");
        }
    }

    private Path builtinDir() {
        return Path.of(storageDir).toAbsolutePath().normalize()
                .resolve("scanners").resolve("builtin").resolve("sonar");
    }

    private Path packagePath() {
        return builtinDir().resolve(STORED_NAME);
    }

    private Path metaPath() {
        return builtinDir().resolve(META_NAME);
    }

    private static String extension(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".tar.gz")) {
            return "gz";
        }
        int i = lower.lastIndexOf('.');
        return i < 0 ? "" : lower.substring(i + 1);
    }

    private static String sanitizeFileName(String name) {
        String n = name.replace('\\', '/');
        int slash = n.lastIndexOf('/');
        if (slash >= 0) {
            n = n.substring(slash + 1);
        }
        n = n.replaceAll("[^a-zA-Z0-9._\\-]", "_");
        return n.isBlank() ? "sonar-scanner.zip" : n;
    }

    private static String guessVersion(String fileName) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(\\d+\\.\\d+(?:\\.\\d+)?(?:\\.\\d+)?)")
                .matcher(fileName);
        if (m.find()) {
            return m.group(1);
        }
        return null;
    }
}
