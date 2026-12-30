package com.vuln.platform.ops;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 按服务类别追加成功操作日志。每个类别每天一个文件，每次成功操作追加一条。
 */
@Component
public class OpsFileLogger {

    public static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final DateTimeFormatter MONTH = DateTimeFormatter.ofPattern("yyyy-MM");

    private final Path opsRoot;
    private final Path toolRoot;
    private final ConcurrentHashMap<String, Object> locks = new ConcurrentHashMap<>();

    public OpsFileLogger(
            @Value("${vuln.ops-log.dir:./logs/ops}") String opsDir,
            @Value("${vuln.tool-log.dir:./logs/tool}") String toolDir) {
        this.opsRoot = Path.of(opsDir).toAbsolutePath().normalize();
        this.toolRoot = Path.of(toolDir).toAbsolutePath().normalize();
    }

    public void append(String category, String text) {
        if (category == null || text == null || text.isBlank()) {
            return;
        }
        LocalDate today = LocalDate.now(ZONE);
        Path file = opsRoot.resolve(category).resolve(today.format(MONTH)).resolve(today.format(DAY) + ".log");
        Object lock = locks.computeIfAbsent(category, key -> new Object());
        synchronized (lock) {
            try {
                Files.createDirectories(file.getParent());
                Files.writeString(file, text.endsWith("\n") ? text : text + "\n", StandardCharsets.UTF_8,
                        java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
            } catch (IOException ex) {
                throw new IllegalStateException("写入运维日志失败: " + category, ex);
            }
        }
    }

    public List<Map<String, Object>> list() {
        List<Map<String, Object>> rows = new ArrayList<>();
        collect(rows, opsRoot, false);
        collect(rows, toolRoot, true);
        rows.sort(Comparator.comparing((Map<String, Object> row) -> String.valueOf(row.get("updatedAt"))).reversed());
        return rows;
    }

    public Path resolve(String category, String month, String name) {
        boolean toolWire = "tool-wire".equals(category);
        Path root = toolWire ? toolRoot : opsRoot;
        if (!OpsCategories.allowed(category) && !toolWire) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知日志类别");
        }
        if (month == null || !month.matches("\\d{4}-\\d{2}") || name == null || !name.matches("\\d{4}-\\d{2}-\\d{2}\\.log")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "日志文件名不合法");
        }
        Path file = (toolWire ? root.resolve(month).resolve(name) : root.resolve(category).resolve(month).resolve(name))
                .toAbsolutePath()
                .normalize();
        if (!file.startsWith(root) || !Files.isRegularFile(file)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "日志文件不存在");
        }
        return file;
    }

    public void zip(OutputStream out, String category) throws IOException {
        List<Map<String, Object>> rows = list();
        try (ZipOutputStream zip = new ZipOutputStream(out, StandardCharsets.UTF_8)) {
            for (Map<String, Object> row : rows) {
                if (category != null && !category.isBlank() && !category.equals(row.get("category"))) {
                    continue;
                }
                Path file = resolve(String.valueOf(row.get("category")), String.valueOf(row.get("month")), String.valueOf(row.get("name")));
                String entry = row.get("label") + "/" + row.get("month") + "/" + row.get("name");
                zip.putNextEntry(new ZipEntry(entry));
                Files.copy(file, zip);
                zip.closeEntry();
            }
        }
    }

    private void collect(List<Map<String, Object>> rows, Path root, boolean toolWire) {
        if (!Files.isDirectory(root)) {
            return;
        }
        try (var walk = Files.walk(root, 3)) {
            walk.filter(path -> path.getFileName().toString().endsWith(".log") && Files.isRegularFile(path))
                    .forEach(path -> {
                        Path rel = root.relativize(path);
                        String category;
                        String month;
                        if (toolWire) {
                            if (rel.getNameCount() != 2) {
                                return;
                            }
                            category = "tool-wire";
                            month = rel.getName(0).toString();
                        } else {
                            if (rel.getNameCount() != 3) {
                                return;
                            }
                            category = rel.getName(0).toString();
                            month = rel.getName(1).toString();
                            if (!OpsCategories.allowed(category)) {
                                return;
                            }
                        }
                        String name = path.getFileName().toString();
                        if (!month.matches("\\d{4}-\\d{2}") || !name.matches("\\d{4}-\\d{2}-\\d{2}\\.log")) {
                            return;
                        }
                        try {
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("category", category);
                            row.put("label", OpsCategories.label(category));
                            row.put("month", month);
                            row.put("name", name);
                            row.put("size", Files.size(path));
                            row.put("updatedAt", Files.getLastModifiedTime(path).toInstant().toString());
                            rows.add(row);
                        } catch (IOException ignored) {
                            // 单个文件读不到就跳过
                        }
                    });
        } catch (IOException ignored) {
            // 目录还没生成
        }
    }
}
