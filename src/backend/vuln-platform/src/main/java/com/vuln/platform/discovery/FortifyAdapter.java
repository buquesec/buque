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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Fortify SSC REST 拉取（/api/v1/projectVersions/{id}/issues）。
 * 无网络或失败时可用 suppliedPayloads / 文件 JSON 联调。
 */
@Component
@RequiredArgsConstructor
public class FortifyAdapter implements ToolAdapter {

    private final RestClient.Builder restClientBuilder;
    private final ObjectMapper objectMapper;
    private final SarifParser sarifParser;

    @Override
    public String adapterCode() {
        return "fortify";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        String base = requireUrl(instance);
        try {
            client(instance).get().uri("/api/v1/projects?limit=1").retrieve().toBodilessEntity();
        } catch (RestClientException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Fortify SSC 连接失败: " + e.getMessage());
        }
    }

    @Override
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            return new PullResult(normalizeList(suppliedPayloads), null);
        }
        Map<String, Object> auth = auth(instance);
        List<String> versionIds = stringList(auth.get("projectVersionIds"));
        if (versionIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "auth_config.projectVersionIds 必填");
        }
        List<Map<String, Object>> all = new ArrayList<>();
        RestClient client = client(instance);
        for (String versionId : versionIds) {
            int start = 0;
            int limit = 200;
            while (true) {
                Map<?, ?> body;
                try {
                    body = client.get()
                            .uri("/api/v1/projectVersions/{id}/issues?start={start}&limit={limit}",
                                    versionId, start, limit)
                            .retrieve()
                            .body(Map.class);
                } catch (RestClientException e) {
                    throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Fortify 拉取失败: " + e.getMessage());
                }
                if (body == null) {
                    break;
                }
                Object data = body.get("data");
                if (!(data instanceof List<?> list) || list.isEmpty()) {
                    break;
                }
                for (Object row : list) {
                    if (row instanceof Map<?, ?> issue) {
                        all.add(normalizeIssue(versionId, issue));
                    }
                }
                if (list.size() < limit) {
                    break;
                }
                start += limit;
                if (start > 50_000) {
                    break;
                }
            }
        }
        return new PullResult(all, null);
    }

    @Override
    public PullResult parseFile(ToolInstance instance, byte[] content, String formatHint) {
        String hint = formatHint == null ? "" : formatHint.toLowerCase(Locale.ROOT);
        if (hint.contains("sarif") || looksLikeSarif(content)) {
            return new PullResult(sarifParser.parse(content), null);
        }
        try {
            JsonNode root = objectMapper.readTree(content);
            List<Map<String, Object>> out = new ArrayList<>();
            JsonNode arr = root.isArray() ? root : root.path("data");
            if (!arr.isArray()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Fortify 文件需为 Issue JSON 数组或 SARIF");
            }
            for (JsonNode n : arr) {
                @SuppressWarnings("unchecked")
                Map<String, Object> map = objectMapper.convertValue(n, Map.class);
                out.add(normalizeIssue("file", map));
            }
            return new PullResult(out, null);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Fortify 文件解析失败: " + e.getMessage());
        }
    }

    private Map<String, Object> normalizeIssue(String versionId, Map<?, ?> issue) {
        Map<String, Object> m = new LinkedHashMap<>();
        String id = str(issue.get("id"));
        if (id == null) {
            id = str(issue.get("issueInstanceId"));
        }
        m.put("key", versionId + ":" + id);
        m.put("message", firstNonBlank(str(issue.get("fullFileName")), str(issue.get("displayName")),
                str(issue.get("issueName")), "Fortify issue"));
        if (str(issue.get("issueName")) != null) {
            m.put("message", str(issue.get("issueName")));
        }
        m.put("severity", mapPriority(str(issue.get("friority")) != null ? str(issue.get("friority")) : str(issue.get("priority"))));
        m.put("rule", firstNonBlank(str(issue.get("checkerName")), str(issue.get("issueName"))));
        String file = str(issue.get("fullFileName"));
        Object line = issue.get("lineNumber");
        if (file != null && line != null) {
            m.put("component", file + ":" + line);
        } else if (file != null) {
            m.put("component", file);
        }
        m.put("type", "VULNERABILITY");
        return m;
    }

    private List<Map<String, Object>> normalizeList(List<Map<String, Object>> raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> m : raw) {
            out.add(normalizeIssue("supplied", m));
        }
        return out;
    }

    static String mapPriority(String p) {
        if (p == null) {
            return "MEDIUM";
        }
        return switch (p.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> "CRITICAL";
            case "high" -> "HIGH";
            case "medium" -> "MEDIUM";
            case "low" -> "LOW";
            default -> p.trim().toUpperCase(Locale.ROOT);
        };
    }

    private RestClient client(ToolInstance instance) {
        Map<String, Object> auth = auth(instance);
        String user = str(auth.get("username"));
        String pass = str(auth.get("password"));
        String basic = Base64.getEncoder().encodeToString(
                ((user == null ? "" : user) + ":" + (pass == null ? "" : pass)).getBytes(StandardCharsets.UTF_8));
        return restClientBuilder.baseUrl(requireUrl(instance))
                .defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE)
                .defaultHeader("Authorization", "Basic " + basic)
                .build();
    }

    private static String requireUrl(ToolInstance instance) {
        String url = instance.getBaseUrl();
        if (url == null || url.isBlank()) {
            Map<String, Object> auth = instance.getAuthConfig();
            if (auth != null && auth.get("sscUrl") != null) {
                url = String.valueOf(auth.get("sscUrl"));
            }
        }
        if (url == null || url.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Fortify sscUrl/baseUrl required");
        }
        return url.replaceAll("/+$", "");
    }

    private static Map<String, Object> auth(ToolInstance instance) {
        return instance.getAuthConfig() == null ? Map.of() : instance.getAuthConfig();
    }

    private static boolean looksLikeSarif(byte[] content) {
        String head = new String(content, 0, Math.min(content.length, 64), StandardCharsets.UTF_8).trim();
        return head.startsWith("{") && head.contains("\"runs\"");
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

    private static List<String> stringList(Object o) {
        if (o == null) {
            return List.of();
        }
        if (o instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object x : list) {
                if (x != null && !String.valueOf(x).isBlank()) {
                    out.add(String.valueOf(x).trim());
                }
            }
            return out;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? List.of() : List.of(s.split("\\s*,\\s*"));
    }
}
