package com.vuln.platform.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.PathResourceResolver;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Release install: serve the built Vue app from {@code vuln.ui.static-dir} on the API port
 * so {@code /api} and the UI share origin. Dev leaves this unset and uses Vite :5173.
 */
@Configuration
public class UiStaticConfig implements WebMvcConfigurer {

    @Value("${vuln.ui.static-dir:}")
    private String staticDir;

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        Path dir = resolveDir();
        if (dir == null) {
            return;
        }
        String location = dir.toUri().toString();
        if (!location.endsWith("/")) {
            location = location + "/";
        }
        registry.addResourceHandler("/**")
                .addResourceLocations(location)
                .resourceChain(true)
                .addResolver(new PathResourceResolver() {
                    @Override
                    protected Resource getResource(String resourcePath, Resource location) throws IOException {
                        if (reserved(resourcePath)) {
                            return null;
                        }
                        String path = resourcePath == null ? "" : resourcePath.replace('\\', '/');
                        if (path.isBlank() || "/".equals(path)) {
                            return location.createRelative("index.html");
                        }
                        Resource resolved = super.getResource(resourcePath, location);
                        if (resolved != null && resolved.exists() && resolved.isReadable()) {
                            try {
                                if (resolved.getFile().isDirectory()) {
                                    return location.createRelative("index.html");
                                }
                            } catch (IOException ignored) {
                                // non-file resources
                            }
                            return resolved;
                        }
                        return location.createRelative("index.html");
                    }
                });
    }

    private Path resolveDir() {
        if (staticDir == null || staticDir.isBlank()) {
            return null;
        }
        Path dir = Path.of(staticDir.trim()).toAbsolutePath().normalize();
        if (!Files.isDirectory(dir) || !Files.isRegularFile(dir.resolve("index.html"))) {
            return null;
        }
        return dir;
    }

    private static boolean reserved(String resourcePath) {
        String p = resourcePath == null ? "" : resourcePath.replace('\\', '/').toLowerCase();
        return p.startsWith("api/")
                || p.equals("api")
                || p.startsWith("actuator")
                || p.startsWith("swagger")
                || p.startsWith("api-docs")
                || p.startsWith("v3/api-docs");
    }
}
