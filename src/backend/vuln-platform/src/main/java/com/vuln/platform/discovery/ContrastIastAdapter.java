package com.vuln.platform.discovery;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.ToolInstance;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * IAST（以 Contrast 风格 REST / Webhook 为参考实现）。
 */
@Component
@RequiredArgsConstructor
public class ContrastIastAdapter implements ToolAdapter {

    private final RestClient.Builder restClientBuilder;
    private final ObjectMapper objectMapper;

    @Override
    public String adapterCode() {
        return "contrast-iast";
    }

    @Override
    public String supportedSourceType() {
        return "IAST";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        Map<String, Object> auth = auth(instance);
        String apiKey = str(auth.get("apiKey"));
        String orgId = str(auth.get("orgId"));
        String serviceKey = str(auth.get("serviceKey"));
        if (apiKey == null || orgId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "IAST 需配置 apiKey 与 orgId");
        }
        try {
            client(instance, apiKey, serviceKey)
                    .get()
                    .uri("/Contrast/api/ng/{org}/applications?limit=1", orgId)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "IAST 连接失败: " + e.getMessage());
        }
    }

    @Override
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            return new PullResult(normalizeList(suppliedPayloads), null);
        }
        Map<String, Object> auth = auth(instance);
        String orgId = str(auth.get("orgId"));
        String appId = str(auth.get("appId"));
        if (appId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "auth_config.appId 必填");
        }
        String apiKey = str(auth.get("apiKey"));
        String serviceKey = str(auth.get("serviceKey"));
        List<Map<String, Object>> all = new ArrayList<>();
        try {
            Map<?, ?> body = client(instance, apiKey, serviceKey)
                    .get()
                    .uri("/Contrast/api/ng/{org}/traces/{app}/filter?limit=200", orgId, appId)
                    .retrieve()
                    .body(Map.class);
            Object traces = body == null ? null : body.get("traces");
            if (traces instanceof List<?> list) {
                for (Object row : list) {
                    if (row instanceof Map<?, ?> t) {
                        all.add(normalizeTrace(t));
                    }
                }
            }
        } catch (RestClientException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "IAST 拉取失败: " + e.getMessage());
        }
        return new PullResult(all, null);
    }

    @Override
    public PullResult parseWebhook(ToolInstance instance, Map<String, String> headers, byte[] body) {
        verifySignature(instance, headers, body);
        try {
            JsonNode root = objectMapper.readTree(body);
            List<Map<String, Object>> out = new ArrayList<>();
            if (root.has("traces") && root.get("traces").isArray()) {
                for (JsonNode n : root.get("traces")) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> map = objectMapper.convertValue(n, Map.class);
                    out.add(normalizeTrace(map));
                }
            } else if (root.isArray()) {
                for (JsonNode n : root) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> map = objectMapper.convertValue(n, Map.class);
                    out.add(normalizeTrace(map));
                }
            } else {
                @SuppressWarnings("unchecked")
                Map<String, Object> map = objectMapper.convertValue(root, Map.class);
                out.add(normalizeTrace(map));
            }
            return new PullResult(out, null);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "IAST Webhook 解析失败: " + e.getMessage());
        }
    }

    private void verifySignature(ToolInstance instance, Map<String, String> headers, byte[] body) {
        Map<String, Object> auth = auth(instance);
        String secret = str(auth.get("webhookSecret"));
        if (secret == null || secret.isBlank()) {
            return;
        }
        String sig = headers.getOrDefault("x-contrast-signature",
                headers.getOrDefault("X-Signature", headers.getOrDefault("x-signature", "")));
        if (sig == null || sig.isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "缺少 Webhook 签名");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String expect = HexFormat.of().formatHex(mac.doFinal(body));
            String got = sig.startsWith("sha256=") ? sig.substring(7) : sig;
            if (!expect.equalsIgnoreCase(got)) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Webhook 签名校验失败");
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "签名校验异常");
        }
    }

    private Map<String, Object> normalizeTrace(Map<?, ?> t) {
        Map<String, Object> m = new LinkedHashMap<>();
        String uuid = str(t.get("uuid"));
        if (uuid == null) {
            uuid = str(t.get("hash"));
        }
        if (uuid == null) {
            uuid = str(t.get("id"));
        }
        m.put("key", uuid != null ? uuid : ("iast-" + System.nanoTime()));
        m.put("message", firstNonBlank(str(t.get("title")), str(t.get("ruleName")), "IAST finding"));
        m.put("severity", mapSeverity(str(t.get("severity"))));
        m.put("rule", firstNonBlank(str(t.get("ruleName")), str(t.get("category"))));
        Object events = t.get("events");
        if (events instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> ev) {
            String file = str(ev.get("file"));
            Object line = ev.get("line");
            if (file != null) {
                m.put("component", line != null ? file + ":" + line : file);
            }
        } else if (str(t.get("fileName")) != null) {
            m.put("component", str(t.get("fileName")));
        }
        m.put("type", "VULNERABILITY");
        return m;
    }

    private List<Map<String, Object>> normalizeList(List<Map<String, Object>> raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> m : raw) {
            out.add(normalizeTrace(m));
        }
        return out;
    }

    static String mapSeverity(String s) {
        if (s == null) {
            return "MEDIUM";
        }
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> "CRITICAL";
            case "high" -> "HIGH";
            case "medium" -> "MEDIUM";
            case "low", "note" -> "LOW";
            default -> s.trim().toUpperCase(Locale.ROOT);
        };
    }

    private RestClient client(ToolInstance instance, String apiKey, String serviceKey) {
        RestClient.Builder b = restClientBuilder.baseUrl(requireBase(instance))
                .defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE)
                .defaultHeader("Authorization", apiKey);
        if (serviceKey != null) {
            b = b.defaultHeader("API-Key", serviceKey);
        }
        return b.build();
    }

    private static String requireBase(ToolInstance instance) {
        if (instance.getBaseUrl() == null || instance.getBaseUrl().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "IAST baseUrl required");
        }
        return instance.getBaseUrl().replaceAll("/+$", "");
    }

    private static Map<String, Object> auth(ToolInstance instance) {
        return instance.getAuthConfig() == null ? Map.of() : instance.getAuthConfig();
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static String firstNonBlank(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }
}
