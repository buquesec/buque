package com.vuln.platform.ops;

import com.vuln.platform.auth.AuthInterceptor;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Locale;

/**
 * 关键操作成功后，按服务类别追加一条中文日志，写明请求参数和响应。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class OpsSuccessLogFilter extends OncePerRequestFilter {

    private static final int MAX_CHARS = 12_000;

    private final OpsFileLogger opsFileLogger;

    public OpsSuccessLogFilter(OpsFileLogger opsFileLogger) {
        this.opsFileLogger = opsFileLogger;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = pathOf(request);
        String method = request.getMethod();
        if (!path.startsWith("/api/") || "OPTIONS".equalsIgnoreCase(method)) {
            return true;
        }
        if (path.startsWith("/api/v1/system/ops-logs")
                || path.startsWith("/api/v1/auth/captcha")
                || path.startsWith("/api/v1/auth/me")
                || path.startsWith("/actuator")) {
            return true;
        }
        String category = categoryOf(method, path);
        return category == null;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        ContentCachingRequestWrapper wrappedRequest = new ContentCachingRequestWrapper(request, 65_536);
        CappedResponse wrappedResponse = new CappedResponse(response, 65_536);
        long started = System.currentTimeMillis();
        try {
            chain.doFilter(wrappedRequest, wrappedResponse);
        } finally {
            wrappedResponse.finish();
            int status = wrappedResponse.getStatus();
            if (status >= 200 && status < 300) {
                try {
                    write(wrappedRequest, wrappedResponse, status, System.currentTimeMillis() - started);
                } catch (RuntimeException ignored) {
                    // 日志写失败不影响已经返回的业务结果
                }
            }
        }
    }

    private void write(ContentCachingRequestWrapper request, CappedResponse response, int status, long elapsedMs) {
        String path = pathOf(request);
        String method = request.getMethod();
        String category = categoryOf(method, path);
        if (category == null) {
            return;
        }
        Object username = request.getAttribute(AuthInterceptor.ATTR_USERNAME);
        StringBuilder out = new StringBuilder();
        out.append("----- ").append(OffsetDateTime.now(OpsFileLogger.ZONE)).append(" -----\n");
        out.append("类别 ").append(OpsCategories.label(category)).append('\n');
        out.append("结果 成功\n");
        out.append("操作人 ").append(username == null ? "未登录" : username).append('\n');
        out.append("来源 ").append(clientIp(request)).append('\n');
        out.append("请求 ").append(method).append(' ').append(path).append('\n');
        String query = request.getQueryString();
        out.append("查询参数\n").append(query == null || query.isBlank() ? "(无)" : redact(query)).append('\n');
        out.append("请求参数\n").append(requestText(request)).append('\n');
        out.append("响应 ").append(status).append(" 耗时 ").append(elapsedMs).append("ms\n");
        out.append("响应内容\n").append(responseText(response)).append('\n');
        opsFileLogger.append(category, out.toString());
    }

    static String categoryOf(String method, String path) {
        String p = path.toLowerCase(Locale.ROOT);
        String category;
        if (p.contains("/import")) {
            category = OpsCategories.IMPORT;
        } else if (p.contains("/export") || p.contains("/download") || p.contains("/report")) {
            category = OpsCategories.EXPORT;
        } else if (p.contains("/query") || p.contains("/search")) {
            category = OpsCategories.QUERY;
        } else if (p.contains("/discovery") || p.contains("/scan") || p.contains("/sonar")
                || p.contains("/ingest") || p.contains("/webhook") || p.contains("/open/")
                || p.contains("/gate")) {
            category = OpsCategories.TOOL;
        } else if (p.contains("/ai") || p.contains("/llm")) {
            category = OpsCategories.AI;
        } else if (p.contains("/work-order") || p.contains("/todo")) {
            category = OpsCategories.WORKORDER;
        } else if (p.contains("/asset") || p.contains("/project") || p.contains("/app-system")
                || p.contains("/repo") || p.contains("/component")) {
            category = OpsCategories.ASSET;
        } else if (p.contains("/vuln") || p.contains("/campaign") || p.contains("/regulatory")
                || p.contains("/whitelist") || p.contains("/baseline")) {
            category = OpsCategories.VULN;
        } else if (p.contains("/auth")) {
            category = OpsCategories.AUTH;
        } else {
            category = OpsCategories.SYSTEM;
        }
        if ("GET".equalsIgnoreCase(method)
                && !OpsCategories.EXPORT.equals(category)
                && !OpsCategories.QUERY.equals(category)) {
            return null;
        }
        return category;
    }

    private static String requestText(ContentCachingRequestWrapper request) {
        String type = request.getContentType();
        if (type != null && type.toLowerCase(Locale.ROOT).startsWith("multipart/")) {
            return "[上传文件，约 " + Math.max(request.getContentLengthLong(), 0) + " 字节]";
        }
        byte[] body = request.getContentAsByteArray();
        if (body.length == 0) {
            return "(无请求体)";
        }
        return clip(redact(new String(body, charset(request.getCharacterEncoding()))));
    }

    private static String responseText(CappedResponse response) {
        String type = response.getContentType();
        if (type != null) {
            String lower = type.toLowerCase(Locale.ROOT);
            if (lower.contains("octet-stream") || lower.contains("spreadsheet") || lower.contains("zip")
                    || lower.contains("pdf") || lower.contains("csv") || lower.startsWith("image/")
                    || lower.contains("application/vnd")) {
                return "[文件 " + type + "，" + response.total + " 字节]";
            }
        }
        if (response.total == 0) {
            return "(空)";
        }
        String text = new String(response.copy(), StandardCharsets.UTF_8);
        if (response.overflow) {
            text = text + "\n…(响应共 " + response.total + " 字节，日志只保留开头)";
        }
        return clip(redact(text));
    }

    private static String redact(String text) {
        String masked = text.replaceAll(
                "(?i)(\"(?:password|oldPassword|newPassword|token|apiKey|api_key|plainKey|secret|authorization|access_token|refresh_token|client_secret|defaultPasswordHint)\"\\s*:\\s*\")[^\"]*",
                "$1***");
        masked = masked.replaceAll(
                "(?i)([?&](?:token|password|access_token|refresh_token|api_key|apikey|secret)=)[^&\\s]*",
                "$1***");
        return masked;
    }

    private static String clip(String text) {
        if (text.length() <= MAX_CHARS) {
            return text;
        }
        return text.substring(0, MAX_CHARS) + "\n…(已截断，原文 " + text.length() + " 字符)";
    }

    private static Charset charset(String encoding) {
        if (encoding == null || encoding.isBlank()) {
            return StandardCharsets.UTF_8;
        }
        try {
            return Charset.forName(encoding);
        } catch (Exception ex) {
            return StandardCharsets.UTF_8;
        }
    }

    private static String pathOf(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String context = request.getContextPath();
        if (context != null && !context.isEmpty() && uri.startsWith(context)) {
            return uri.substring(context.length());
        }
        return uri;
    }

    private static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            int comma = forwarded.indexOf(',');
            return (comma < 0 ? forwarded : forwarded.substring(0, comma)).trim();
        }
        return request.getRemoteAddr();
    }

    private static final class CappedResponse extends HttpServletResponseWrapper {
        private final int max;
        private final java.io.ByteArrayOutputStream kept = new java.io.ByteArrayOutputStream();
        private long total;
        private boolean overflow;
        private ServletOutputStream stream;
        private PrintWriter writer;

        private CappedResponse(HttpServletResponse response, int max) {
            super(response);
            this.max = max;
        }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            if (stream == null) {
                ServletOutputStream raw = super.getOutputStream();
                stream = new ServletOutputStream() {
                    @Override
                    public boolean isReady() {
                        return true;
                    }

                    @Override
                    public void setWriteListener(WriteListener listener) {
                    }

                    @Override
                    public void write(int b) throws IOException {
                        raw.write(b);
                        total++;
                        if (kept.size() < max) {
                            kept.write(b);
                        } else {
                            overflow = true;
                        }
                    }
                };
            }
            return stream;
        }

        @Override
        public PrintWriter getWriter() throws IOException {
            if (writer == null) {
                writer = new PrintWriter(new OutputStreamWriter(getOutputStream(), StandardCharsets.UTF_8));
            }
            return writer;
        }

        private void finish() {
            if (writer != null) {
                writer.flush();
            }
        }

        private byte[] copy() {
            return kept.toByteArray();
        }
    }
}
