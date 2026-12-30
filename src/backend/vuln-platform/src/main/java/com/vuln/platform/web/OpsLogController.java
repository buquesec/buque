package com.vuln.platform.web;

import com.vuln.platform.ops.OpsCategories;
import com.vuln.platform.ops.OpsFileLogger;
import com.vuln.platform.service.MenuPermissionService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system/ops-logs")
@RequiredArgsConstructor
public class OpsLogController {

    private final OpsFileLogger opsFileLogger;
    private final CurrentUserResolver currentUserResolver;
    private final MenuPermissionService menuPermissionService;

    @GetMapping
    public List<Map<String, Object>> list(HttpServletRequest request) {
        permit(request);
        return opsFileLogger.list();
    }

    @GetMapping("/file")
    public ResponseEntity<byte[]> file(
            @RequestParam String category,
            @RequestParam String month,
            @RequestParam String name,
            HttpServletRequest request) throws Exception {
        permit(request);
        Path file = opsFileLogger.resolve(category, month, name);
        String filename = OpsCategories.label(category) + "-" + name;
        return ResponseEntity.ok()
                .contentType(MediaType.TEXT_PLAIN)
                .header(HttpHeaders.CONTENT_DISPOSITION, attachment(filename))
                .body(Files.readAllBytes(file));
    }

    @GetMapping("/pack")
    public ResponseEntity<byte[]> pack(
            @RequestParam(required = false) String category,
            HttpServletRequest request) throws Exception {
        permit(request);
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        opsFileLogger.zip(buffer, category);
        String filename = (category == null || category.isBlank())
                ? "运维日志.zip"
                : OpsCategories.label(category) + "-日志.zip";
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/zip"))
                .header(HttpHeaders.CONTENT_DISPOSITION, attachment(filename))
                .body(buffer.toByteArray());
    }

    private void permit(HttpServletRequest request) {
        menuPermissionService.requireAny(
                currentUserResolver.resolve(request),
                "system.logs",
                "system.logs.query",
                "system.logs.download");
    }

    private static String attachment(String filename) {
        return ContentDisposition.attachment()
                .filename(filename, StandardCharsets.UTF_8)
                .build()
                .toString();
    }
}
