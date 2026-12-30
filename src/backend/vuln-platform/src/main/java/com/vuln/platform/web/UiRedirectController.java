package com.vuln.platform.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * {@code /} is not served by the {@code /**} resource handler. Release mode returns the Vue
 * {@code index.html}; local Vite dev redirects to {@code vuln.ui.url}.
 */
@RestController
public class UiRedirectController {

    @Value("${vuln.ui.static-dir:}")
    private String staticDir;

    @Value("${vuln.ui.url:http://127.0.0.1:5173}")
    private String uiUrl;

    @GetMapping("/")
    public ResponseEntity<?> home() {
        Resource index = packagedIndex();
        if (index != null) {
            return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(index);
        }
        String target = uiUrl.endsWith("/") ? uiUrl : uiUrl + "/";
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build();
    }

    private Resource packagedIndex() {
        if (staticDir == null || staticDir.isBlank()) {
            return null;
        }
        Path index = Path.of(staticDir.trim()).toAbsolutePath().normalize().resolve("index.html");
        if (!Files.isRegularFile(index)) {
            return null;
        }
        return new FileSystemResource(index);
    }
}
