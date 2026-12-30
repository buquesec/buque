package com.vuln.platform.service.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * OpenAI-compatible {@code /chat/completions} client
 * (OpenAI / DeepSeek / Qwen compatible-mode / Azure / custom API gateway).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class LlmClient {

    public static final String AUTH_BEARER = "BEARER";
    public static final String AUTH_API_KEY = "API_KEY";

    private static final Pattern LOOSE_KEY = Pattern.compile(
            "[\"'「]?(summary|risk|howToFix|falsePositiveHint|remediationDraft|regNo|title|agency|"
                    + "sourceType|docNo|noticeName|issuedAt|cveId|cnvdId|cnnvdId|vendorVulnId|severity|"
                    + "vulnType|affectedComponent|affectedVersionRange|investigateDeadline|fixDeadline|"
                    + "applyYear|batchLabel|investigateScope|remediationReq|referenceUrl)[\"'」]?\\s*[：:]",
            Pattern.CASE_INSENSITIVE);

    private final ObjectMapper objectMapper;

    @Value("${vuln.ai.timeout-seconds:60}")
    private int timeoutSeconds;

    private final HttpClient httpClient = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(15))
            .build();

    public record Endpoint(
            String baseUrl,
            String apiKey,
            String model,
            String authType,
            Map<String, String> extraHeaders) {
        boolean ready() {
            return notBlank(baseUrl) && notBlank(apiKey) && notBlank(model);
        }
    }

    public record ChatOutcome(boolean ok, JsonNode json, String content, String error, int httpStatus, String endpoint) {
        public static ChatOutcome fail(String error, int status, String endpoint) {
            return new ChatOutcome(false, null, "", error, status, endpoint);
        }
    }

    public ChatOutcome chatJson(Endpoint ep, String system, String user) {
        return chatJson(ep, system, user, 2200);
    }

    public ChatOutcome chatJson(Endpoint ep, String system, String user, int maxTokens) {
        ChatOutcome raw = chat(ep, system, user, maxTokens, false);
        if (!raw.ok()) {
            return raw;
        }
        try {
            return new ChatOutcome(true, parseJsonObject(raw.content()), raw.content(), null, raw.httpStatus(), raw.endpoint());
        } catch (Exception e) {
            return ChatOutcome.fail("模型未返回 JSON：" + clip(raw.content(), 180), raw.httpStatus(), raw.endpoint());
        }
    }

    public ChatOutcome ping(Endpoint ep) {
        return chat(ep, "You are a connectivity probe. Reply with the single word pong.", "ping", 16, true);
    }

    public ChatOutcome chat(Endpoint ep, String system, String user, int maxTokens, boolean allowPlain) {
        if (ep == null || !ep.ready()) {
            return ChatOutcome.fail("未配置接口地址、模型和 API Key", 0, "");
        }
        String url = completionsUrl(ep.baseUrl());
        try {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("model", ep.model().trim());
            payload.put("temperature", allowPlain ? 0 : 0.2);
            payload.put("max_tokens", Math.max(16, Math.min(maxTokens, 4096)));
            payload.put("messages", List.of(
                    Map.of("role", "system", "content", system),
                    Map.of("role", "user", "content", user)));
            String body = objectMapper.writeValueAsString(payload);
            int timeout = Math.max(10, Math.min(timeoutSeconds, 180));
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(timeout))
                    .header("Content-Type", "application/json; charset=UTF-8")
                    .header("Accept", "application/json");
            applyAuth(builder, ep);
            applyExtraHeaders(builder, ep.extraHeaders());
            HttpRequest request = builder.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int status = response.statusCode();
            String respBody = response.body() == null ? "" : response.body();
            if (status < 200 || status >= 300) {
                log.warn("LLM HTTP {} from {}: {}", status, url, clip(respBody, 240));
                return ChatOutcome.fail(httpError(status, respBody), status, url);
            }
            JsonNode root = objectMapper.readTree(respBody);
            String content = extractContent(root);
            if (content.isBlank()) {
                String err = root.path("error").path("message").asText("");
                if (err.isBlank()) {
                    err = "网关返回空内容";
                }
                return ChatOutcome.fail(err, status, url);
            }
            if (allowPlain) {
                return new ChatOutcome(true, root, content, null, status, url);
            }
            return new ChatOutcome(true, root, content, null, status, url);
        } catch (IllegalArgumentException e) {
            return ChatOutcome.fail("接口地址无效：" + e.getMessage(), 0, url);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ChatOutcome.fail("调用被中断", 0, url);
        } catch (Exception e) {
            log.warn("LLM call failed: {}", e.toString());
            return ChatOutcome.fail(networkError(e), 0, url);
        }
    }

    static String completionsUrl(String baseUrl) {
        String raw = baseUrl == null ? "" : baseUrl.trim();
        String query = "";
        int q = raw.indexOf('?');
        if (q >= 0) {
            query = raw.substring(q);
            raw = raw.substring(0, q);
        }
        while (raw.endsWith("/")) {
            raw = raw.substring(0, raw.length() - 1);
        }
        if (raw.contains("/chat/completions")) {
            return raw + query;
        }
        String path = pathOf(raw);
        String last = lastSegment(path);
        if (last.matches("v\\d+")) {
            return raw + "/chat/completions" + query;
        }
        if (path.isEmpty() || "/".equals(path)) {
            return raw + "/v1/chat/completions" + query;
        }
        return raw + "/chat/completions" + query;
    }

    JsonNode parseJsonObject(String content) throws Exception {
        return parseJsonObject(content, objectMapper);
    }

    static JsonNode parseJsonObject(String content, ObjectMapper mapper) throws Exception {
        String raw = unwrapFence(content);
        Exception last = null;
        for (String candidate : jsonCandidates(raw)) {
            try {
                JsonNode node = mapper.readTree(candidate);
                if (node != null && node.isObject()) {
                    return node;
                }
                if (node != null && node.isArray()) {
                    var wrap = mapper.createObjectNode();
                    wrap.set("items", node);
                    return wrap;
                }
            } catch (Exception e) {
                last = e;
            }
        }
        Map<String, String> loose = extractLooseFields(raw);
        if (!loose.isEmpty()) {
            return mapper.valueToTree(loose);
        }
        if (last != null) {
            throw last;
        }
        throw new IllegalArgumentException("empty json");
    }

    static String unwrapFence(String content) {
        String s = content == null ? "" : content.trim();
        if (s.startsWith("```")) {
            int nl = s.indexOf('\n');
            int fence = s.lastIndexOf("```");
            if (nl > 0 && fence > nl) {
                s = s.substring(nl + 1, fence).trim();
            } else if (s.startsWith("```json")) {
                s = s.substring(7).trim();
            }
        }
        return s;
    }

    static List<String> jsonCandidates(String raw) {
        List<String> out = new ArrayList<>();
        String isolated = isolateObject(raw);
        out.add(isolated);
        String escaped = escapeRawControlsInStrings(isolated);
        if (!escaped.equals(isolated)) {
            out.add(escaped);
        }
        String noTrail = escaped.replaceAll(",\\s*([}\\]])", "$1");
        if (!noTrail.equals(escaped)) {
            out.add(noTrail);
        }
        return out;
    }

    static String isolateObject(String s) {
        if (s == null) {
            return "";
        }
        String t = s.trim();
        if (t.startsWith("[")) {
            int end = t.lastIndexOf(']');
            if (end > 0) {
                return t.substring(0, end + 1);
            }
        }
        int start = t.indexOf('{');
        int end = t.lastIndexOf('}');
        if (start >= 0 && end > start) {
            return t.substring(start, end + 1);
        }
        if (t.contains(":") && (t.contains("\"") || t.contains("summary") || t.contains("regNo"))) {
            if (t.endsWith(",")) {
                t = t.substring(0, t.length() - 1).trim();
            }
            return "{" + t + "}";
        }
        return t;
    }

    static String escapeRawControlsInStrings(String json) {
        if (json == null || json.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(json.length() + 16);
        boolean inString = false;
        boolean escape = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inString) {
                if (escape) {
                    out.append(c);
                    escape = false;
                    continue;
                }
                if (c == '\\') {
                    out.append(c);
                    escape = true;
                    continue;
                }
                if (c == '"') {
                    inString = false;
                    out.append(c);
                    continue;
                }
                if (c == '\n') {
                    out.append("\\n");
                    continue;
                }
                if (c == '\r') {
                    out.append("\\r");
                    continue;
                }
                if (c == '\t') {
                    out.append("\\t");
                    continue;
                }
                if (c < 0x20) {
                    continue;
                }
                out.append(c);
                continue;
            }
            if (c == '"') {
                inString = true;
            }
            out.append(c);
        }
        return out.toString();
    }

    static Map<String, String> extractLooseFields(String raw) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        if (raw == null || raw.isBlank()) {
            return out;
        }
        Matcher m = LOOSE_KEY.matcher(raw);
        List<int[]> hits = new ArrayList<>();
        List<String> keys = new ArrayList<>();
        while (m.find()) {
            keys.add(m.group(1));
            hits.add(new int[] { m.start(), m.end() });
        }
        for (int i = 0; i < keys.size(); i++) {
            int from = hits.get(i)[1];
            int to = i + 1 < hits.size() ? hits.get(i + 1)[0] : raw.length();
            String val = raw.substring(from, to).trim();
            val = val.replace("\\n", "\n").replace("\\t", "\t").trim();
            if (val.endsWith(",")) {
                val = val.substring(0, val.length() - 1).trim();
            }
            if (val.endsWith("}")) {
                val = val.substring(0, val.length() - 1).trim();
            }
            if (val.length() >= 2) {
                char a = val.charAt(0);
                char b = val.charAt(val.length() - 1);
                if ((a == '"' && b == '"') || (a == '\'' && b == '\'') || (a == '「' && b == '」')) {
                    val = val.substring(1, val.length() - 1);
                }
            }
            out.putIfAbsent(keys.get(i), val.trim());
        }
        return out;
    }

    static Map<String, String> parseExtraHeaders(Object raw, ObjectMapper mapper) {
        if (raw == null) {
            return Map.of();
        }
        if (raw instanceof Map<?, ?> map) {
            LinkedHashMap<String, String> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (e.getKey() == null || e.getValue() == null) {
                    continue;
                }
                String k = String.valueOf(e.getKey()).trim();
                String v = String.valueOf(e.getValue()).trim();
                if (!k.isEmpty()) {
                    out.put(k, v);
                }
            }
            return out;
        }
        String s = String.valueOf(raw).trim();
        if (s.isEmpty() || "{}".equals(s)) {
            return Map.of();
        }
        try {
            JsonNode node = mapper.readTree(s);
            if (!node.isObject()) {
                return Map.of();
            }
            LinkedHashMap<String, String> out = new LinkedHashMap<>();
            node.fields().forEachRemaining(e -> {
                if (!e.getValue().isNull()) {
                    out.put(e.getKey(), e.getValue().asText(""));
                }
            });
            return out;
        } catch (Exception e) {
            throw new IllegalArgumentException("额外请求头须为 JSON 对象，例如 {\"X-Gateway-Key\":\"...\"}");
        }
    }

    static String extraHeadersJson(Map<String, String> headers, ObjectMapper mapper) {
        try {
            return mapper.writeValueAsString(headers == null ? Map.of() : headers);
        } catch (Exception e) {
            return "{}";
        }
    }

    private void applyAuth(HttpRequest.Builder builder, Endpoint ep) {
        String type = ep.authType() == null ? AUTH_BEARER : ep.authType().trim().toUpperCase(Locale.ROOT);
        String key = ep.apiKey().trim();
        if (AUTH_API_KEY.equals(type)) {
            builder.header("api-key", key);
        } else {
            builder.header("Authorization", "Bearer " + key);
        }
    }

    private static void applyExtraHeaders(HttpRequest.Builder builder, Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return;
        }
        int n = 0;
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (n++ >= 20) {
                break;
            }
            String name = e.getKey() == null ? "" : e.getKey().trim();
            String value = e.getValue() == null ? "" : e.getValue().trim();
            if (!isSafeHeaderName(name) || name.equalsIgnoreCase("Authorization")
                    || name.equalsIgnoreCase("api-key") || name.equalsIgnoreCase("Content-Type")) {
                continue;
            }
            builder.header(name, value);
        }
    }

    private static boolean isSafeHeaderName(String name) {
        if (name == null || name.isEmpty() || name.length() > 64) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c <= 32 || c >= 127 || c == ':' || c == '\r' || c == '\n') {
                return false;
            }
        }
        return true;
    }

    private static String extractContent(JsonNode root) {
        JsonNode content = root.path("choices").path(0).path("message").path("content");
        if (content.isMissingNode() || content.isNull()) {
            return "";
        }
        if (content.isTextual()) {
            return content.asText("");
        }
        if (content.isArray()) {
            StringBuilder sb = new StringBuilder();
            for (JsonNode part : content) {
                if (part.isTextual()) {
                    sb.append(part.asText());
                } else if (part.has("text")) {
                    sb.append(part.path("text").asText(""));
                }
            }
            return sb.toString().trim();
        }
        return content.asText("");
    }

    private static String httpError(int status, String body) {
        String msg = extractErrorMessage(body);
        String hint = switch (status) {
            case 401, 403 -> "鉴权失败，请检查 API Key 或网关令牌";
            case 404 -> "接口路径不存在，请核对网关地址是否指向 /chat/completions";
            case 429 -> "调用过于频繁或额度用尽";
            default -> "HTTP " + status;
        };
        if (msg.isBlank()) {
            return hint;
        }
        return hint + "：" + clip(msg, 180);
    }

    private static String extractErrorMessage(String body) {
        if (body == null || body.isBlank()) {
            return "";
        }
        try {
            JsonNode n = new ObjectMapper().readTree(body);
            String m = n.path("error").path("message").asText("");
            if (m.isBlank()) {
                m = n.path("message").asText("");
            }
            return m;
        } catch (Exception e) {
            return clip(body, 160);
        }
    }

    private static String networkError(Exception e) {
        Throwable t = e;
        while (t.getCause() != null && t.getCause() != t) {
            t = t.getCause();
        }
        String name = t.getClass().getSimpleName();
        if (t instanceof ConnectException || name.contains("Connect")) {
            return "连不上接口地址，请检查网关是否可达、本机是否需要代理";
        }
        if (name.contains("SSL") || name.contains("Certificate") || name.contains("Handshake")) {
            return "TLS 握手失败，请检查网关证书是否受信任";
        }
        if (name.contains("Timeout") || name.contains("timed out")) {
            return "调用超时，请检查网关延迟或增大 VULN_AI_TIMEOUT";
        }
        String msg = Optional.ofNullable(t.getMessage()).orElse(e.getMessage());
        return "调用失败：" + clip(msg == null ? name : msg, 160);
    }

    private static String pathOf(String url) {
        try {
            String p = URI.create(url).getPath();
            return p == null ? "" : p;
        } catch (Exception e) {
            return "";
        }
    }

    private static String lastSegment(String path) {
        if (path == null || path.isBlank() || "/".equals(path)) {
            return "";
        }
        String p = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        int i = p.lastIndexOf('/');
        return i < 0 ? p : p.substring(i + 1);
    }

    private static String clip(String s, int max) {
        if (s == null) {
            return "";
        }
        String one = s.replace('\n', ' ').replace('\r', ' ').trim();
        return one.length() > max ? one.substring(0, max) + "…" : one;
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
