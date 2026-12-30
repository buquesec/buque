package com.vuln.platform.discovery;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.List;
import java.util.Locale;

/**
 * 工具对接的请求和回应写入独立日志：每月一个目录，每天一个文件。
 */
@Component
public class ToolExchangeLogger {

    static final Logger LOG = LoggerFactory.getLogger("tool.exchange");
    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final int MAX_CHARS = 1_048_576;

    @PostConstruct
    void ready() {
        LOG.info("----- {} -----\n工具对接日志已启用。按月建目录，每天一个文件。\n", OffsetDateTime.now(ZONE));
    }

    public void http(String method, URI uri, HttpHeaders requestHeaders, byte[] requestBody,
                     Integer status, HttpHeaders responseHeaders, byte[] responseBody,
                     long elapsedMs, String error) {
        StringBuilder out = new StringBuilder();
        out.append("----- ").append(OffsetDateTime.now(ZONE)).append(" -----\n");
        out.append("请求 ").append(method).append(' ').append(redactUri(uri)).append('\n');
        appendHeaders(out, "请求头", requestHeaders);
        out.append("请求体\n").append(text(requestHeaders, requestBody)).append('\n');
        if (error != null) {
            out.append("回应失败 耗时 ").append(elapsedMs).append("ms\n").append(error).append('\n');
        } else {
            out.append("回应 ").append(status).append(" 耗时 ").append(elapsedMs).append("ms\n");
            appendHeaders(out, "回应头", responseHeaders);
            out.append("回应体\n").append(text(responseHeaders, responseBody)).append('\n');
        }
        LOG.info(out.toString());
    }

    public void command(String tool, List<String> command, Integer exitCode, String output, long elapsedMs, String error) {
        StringBuilder out = new StringBuilder();
        out.append("----- ").append(OffsetDateTime.now(ZONE)).append(" -----\n");
        out.append("请求 ").append(tool).append('\n');
        out.append(redactCommand(command)).append('\n');
        if (error != null && exitCode == null) {
            out.append("回应失败 耗时 ").append(elapsedMs).append("ms\n").append(error).append('\n');
        } else {
            out.append("回应 退出码 ").append(exitCode).append(" 耗时 ").append(elapsedMs).append("ms\n");
            if (error != null) {
                out.append(error).append('\n');
            }
            out.append("回应体\n").append(clip(redactSecrets(output == null ? "" : output))).append('\n');
        }
        LOG.info(out.toString());
    }

    private static void appendHeaders(StringBuilder out, String title, HttpHeaders headers) {
        out.append(title).append('\n');
        if (headers == null || headers.isEmpty()) {
            out.append("(无)\n");
            return;
        }
        headers.forEach((name, values) -> {
            String shown = secretHeader(name) ? "***" : String.join(", ", values);
            out.append(name).append(": ").append(shown).append('\n');
        });
    }

    private static boolean secretHeader(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.contains("authorization")
                || lower.contains("api-key")
                || lower.contains("apikey")
                || lower.contains("token")
                || lower.contains("cookie")
                || lower.contains("secret")
                || lower.contains("password");
    }

    private static String redactUri(URI uri) {
        if (uri == null) {
            return "";
        }
        return uri.toString().replaceAll(
                "(?i)([?&](?:token|password|access_token|refresh_token|api_key|apikey|secret|sonar\\.login|sonar\\.token)=)[^&\\s]*",
                "$1***");
    }

    private static String redactCommand(List<String> command) {
        if (command == null || command.isEmpty()) {
            return "(无)";
        }
        StringBuilder out = new StringBuilder();
        boolean hideNext = false;
        for (String arg : command) {
            if (!out.isEmpty()) {
                out.append(' ');
            }
            if (hideNext) {
                out.append("***");
                hideNext = false;
                continue;
            }
            String lower = arg.toLowerCase(Locale.ROOT);
            if ("--password".equals(lower) || "--token".equals(lower)) {
                out.append(arg);
                hideNext = true;
                continue;
            }
            out.append(redactSecrets(arg));
        }
        return out.toString();
    }

    private static String redactSecrets(String text) {
        String masked = text.replaceAll(
                "(?i)([?&](?:token|password|access_token|refresh_token|api_key|apikey|secret)=)[^&\\s]*",
                "$1***");
        masked = masked.replaceAll(
                "(?i)(sonar\\.(?:token|login|password)\\s*[=:]\\s*)\\S+",
                "$1***");
        masked = masked.replaceAll(
                "(?i)((?:password|client_secret|access_token|refresh_token|api_key|apiKey|secret)\"?\\s*[=:]\\s*\"?)[^\"&\\s]+",
                "$1***");
        return masked;
    }

    private static String text(HttpHeaders headers, byte[] body) {
        if (body == null || body.length == 0) {
            return "(空)";
        }
        if (binary(headers, body)) {
            return "[二进制 " + body.length + " 字节]";
        }
        Charset charset = StandardCharsets.UTF_8;
        if (headers != null && headers.getContentType() != null && headers.getContentType().getCharset() != null) {
            charset = headers.getContentType().getCharset();
        }
        return clip(redactSecrets(new String(body, charset)));
    }

    private static boolean binary(HttpHeaders headers, byte[] body) {
        if (headers != null) {
            MediaType type = headers.getContentType();
            if (type != null) {
                String value = type.toString().toLowerCase(Locale.ROOT);
                if (value.startsWith("image/") || value.startsWith("audio/") || value.startsWith("video/")
                        || value.contains("octet-stream") || value.contains("application/zip")
                        || value.contains("application/gzip") || value.contains("application/pdf")
                        || value.contains("multipart/")) {
                    return true;
                }
            }
        }
        int n = Math.min(body.length, 512);
        for (int i = 0; i < n; i++) {
            if (body[i] == 0) {
                return true;
            }
        }
        return false;
    }

    private static String clip(String text) {
        if (text.length() <= MAX_CHARS) {
            return text;
        }
        return text.substring(0, MAX_CHARS) + "\n…(已截断，原文 " + text.length() + " 字符)";
    }
}
