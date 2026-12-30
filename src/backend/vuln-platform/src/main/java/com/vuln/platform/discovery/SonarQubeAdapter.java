package com.vuln.platform.discovery;

import com.vuln.platform.domain.ToolInstance;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * SonarQube / SonarCloud：拉取 {@code /api/issues/search} 与 {@code /api/hotspots/search}，
 * 并支持 {@code /api/projects/search} 列出可选项目。
 */
@Component
public class SonarQubeAdapter implements ToolAdapter {

    private final RestClient.Builder restClientBuilder;

    public SonarQubeAdapter(RestClient.Builder restClientBuilder) {
        this.restClientBuilder = restClientBuilder;
    }

    @Override
    public String adapterCode() {
        return "sonarqube";
    }

    @Override
    public String supportedSourceType() {
        return "SAST";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        String base = requireBaseUrl(instance);
        if (isDemoConfig(instance)) {
            // 种子演示实例：只校验必填配置，不探测本机未启动的 Sonar
            return;
        }
        String token = tokenOf(instance);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 SonarQube Token（auth_config.token）");
        }
        try {
            ResponseEntity<Map> resp = client(base, token)
                    .get()
                    .uri("/api/system/status")
                    .retrieve()
                    .toEntity(Map.class);
            if (!resp.getStatusCode().is2xxSuccessful()) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                        "SonarQube 连接失败: HTTP " + resp.getStatusCode().value());
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (RestClientException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, friendlyConnectError(base, e));
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, friendlyConnectError(base, e));
        }
    }

    public static boolean isDemoConfig(ToolInstance instance) {
        Map<String, Object> auth = instance.getAuthConfig();
        if (auth != null) {
            Object demo = auth.get("demo");
            if (Boolean.TRUE.equals(demo) || "true".equalsIgnoreCase(String.valueOf(demo))) {
                return true;
            }
        }
        String token = tokenOf(instance);
        return token != null && "demo".equalsIgnoreCase(token);
    }

    static String friendlyConnectError(String baseUrl, Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String detail = root.getMessage() != null ? root.getMessage() : e.getMessage();
        String lower = detail == null ? "" : detail.toLowerCase(Locale.ROOT);
        if (root instanceof java.net.ConnectException
                || lower.contains("connection refused")
                || lower.contains("connect timed out")
                || lower.contains("connection timed out")
                || lower.contains("no route to host")
                || lower.contains("i/o error")
                || lower.contains("failed to connect")) {
            return "无法连接到 SonarQube（" + baseUrl + "）。请确认服务已启动，并在「编辑」中填写正确的地址与 Token。";
        }
        if (detail == null || detail.isBlank() || "null".equalsIgnoreCase(detail.trim())) {
            return "无法连接到 SonarQube（" + baseUrl + "）。请检查网络与地址配置。";
        }
        return "SonarQube 连接失败: " + detail;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> listRemoteProjects(ToolInstance instance, String query) {
        if (isDemoConfig(instance)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "演示配置无法拉取项目列表，请先填写真实 Token");
        }
        String base = requireBaseUrl(instance);
        String token = tokenOf(instance);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 SonarQube Token（auth_config.token）");
        }
        RestClient client = client(base, token);
        List<Map<String, Object>> out = new ArrayList<>();
        int page = 1;
        int pageSize = 100;
        String q = query == null ? "" : query.trim();
        while (true) {
            final int p = page;
            Map<String, Object> body;
            try {
                body = client.get().uri(ub -> {
                    var b = ub.path("/api/projects/search")
                            .queryParam("ps", pageSize)
                            .queryParam("p", p);
                    if (!q.isEmpty()) {
                        b = b.queryParam("q", q);
                    }
                    return b.build();
                }).retrieve().body(Map.class);
            } catch (RestClientException e) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "SonarQube 项目列表拉取失败: " + e.getMessage());
            }
            if (body == null) {
                break;
            }
            List<Map<String, Object>> comps = (List<Map<String, Object>>) body.getOrDefault("components", List.of());
            for (Map<String, Object> c : comps) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("key", str(c.get("key")));
                row.put("name", str(c.get("name")) != null ? str(c.get("name")) : str(c.get("key")));
                row.put("qualifier", str(c.get("qualifier")));
                row.put("visibility", str(c.get("visibility")));
                out.add(row);
            }
            Object totalObj = pagingTotal(body);
            int totalCount = totalObj instanceof Number n ? n.intValue() : comps.size();
            if (page * pageSize >= totalCount || comps.isEmpty()) {
                break;
            }
            page++;
            if (page > 50) {
                break;
            }
        }
        return out;
    }

    private static Object pagingTotal(Map<String, Object> body) {
        Object paging = body.get("paging");
        if (paging instanceof Map<?, ?> map) {
            return map.get("total");
        }
        return body.get("total");
    }

    @Override
    @SuppressWarnings("unchecked")
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            Map<String, Object> auth0 = instance.getAuthConfig() == null ? Map.of() : instance.getAuthConfig();
            QueryPlan plan0 = resolveQueryPlan(auth0);
            return new PullResult(filterByPlatformSeverity(normalizeAll(suppliedPayloads), plan0.severities), null);
        }
        if (isDemoConfig(instance)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "演示配置无法拉取 Issue，请先填写真实 Token");
        }
        String base = requireBaseUrl(instance);
        String token = tokenOf(instance);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 SonarQube Token（auth_config.token）");
        }
        Map<String, Object> auth = instance.getAuthConfig() == null ? Map.of() : instance.getAuthConfig();

        List<String> projectKeys = stringList(auth.get("projectKeys"));
        String branch = str(auth.get("branch"));
        QueryPlan plan = resolveQueryPlan(auth);
        String updatedAfter = instance.getSyncCursor();
        List<Map<String, Object>> all = new ArrayList<>();
        String newestUpdate = updatedAfter;

        RestClient client = client(base, token);
        if (!plan.issueTypes.isEmpty()) {
            PullSlice issues = pullIssues(client, projectKeys, branch, plan.issueTypes, plan.issueStatuses,
                    plan.severities, updatedAfter);
            all.addAll(filterByPlatformSeverity(issues.items, plan.severities));
            newestUpdate = maxCursor(newestUpdate, issues.newestUpdate);
        }
        if (plan.includeHotspots) {
            PullSlice hotspots = pullHotspots(client, projectKeys, branch, plan.hotspotStatuses, updatedAfter);
            all.addAll(filterByPlatformSeverity(hotspots.items, plan.severities));
            newestUpdate = maxCursor(newestUpdate, hotspots.newestUpdate);
        }
        return new PullResult(all, newestUpdate);
    }

    @Override
    public List<AdapterCapability> listCapabilities() {
        return List.of(
                new AdapterCapability(
                        "testConnection", "试连接", "探测 Sonar 服务状态",
                        true, false, "GET", "/api/system/status",
                        List.of(), Map.of()),
                new AdapterCapability(
                        "listProjects", "查询项目", "列出可同步的 Sonar 项目",
                        true, false, "GET", "/api/projects/search",
                        List.of("q"), Map.of()),
                new AdapterCapability(
                        "createProject", "创建项目", "按 projectKey/name 创建本地项目（逻辑固定）",
                        true, false, "POST", "/api/projects/create",
                        List.of("project", "name"), Map.of()),
                new AdapterCapability(
                        "pullIssues", "拉取 Issue", "拉取安全类 Issue（查询条件可配）",
                        false, true, "GET", "/api/issues/search",
                        List.of("types", "statuses", "severities", "includeHotspots"),
                        Map.of(
                                "types", List.of("VULNERABILITY"),
                                "statuses", List.of("OPEN", "CONFIRMED", "REOPENED"),
                                "severities", List.of("CRITICAL", "HIGH", "MEDIUM", "LOW"),
                                "includeHotspots", true)),
                new AdapterCapability(
                        "pullHotspots", "拉取 Hotspot", "拉取 Security Hotspot（查询条件可配；级别在拉取后按平台等级二次过滤）",
                        false, true, "GET", "/api/hotspots/search",
                        List.of("status", "severities"),
                        Map.of("status", List.of("TO_REVIEW"),
                                "severities", List.of("CRITICAL", "HIGH", "MEDIUM", "LOW")))
        );
    }

    @Override
    public Map<String, Object> createRemoteProject(ToolInstance instance, String projectKey, String projectName) {
        if (isDemoConfig(instance)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "演示配置无法创建项目，请先填写真实 Token");
        }
        String key = str(projectKey);
        if (key == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "projectKey required");
        }
        String name = str(projectName) != null ? str(projectName) : key;
        String base = requireBaseUrl(instance);
        String token = tokenOf(instance);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 SonarQube Token（auth_config.token）");
        }
        try {
            // 用 form body + UTF-8，避免中文 name 放在 query 被按 Latin-1 解码成乱码
            String form = "project=" + urlEncode(key) + "&name=" + urlEncode(name);
            client(base, token).post()
                    .uri("/api/projects/create")
                    .contentType(new MediaType(MediaType.APPLICATION_FORM_URLENCODED, StandardCharsets.UTF_8))
                    .body(form)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientException e) {
            String msg = e.getMessage() == null ? "" : e.getMessage();
            if (msg.toLowerCase(Locale.ROOT).contains("already") || msg.contains("exists")) {
                // idempotent
            } else {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "SonarQube 创建项目失败: " + e.getMessage());
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", key);
        out.put("name", name);
        return out;
    }

    /**
     * 轮询 Compute Engine 任务直至 SUCCESS / FAILED，或超时。
     *
     * @return 最终 status（SUCCESS / FAILED / CANCELED / TIMEOUT）
     */
    @SuppressWarnings("unchecked")
    public String waitForCeTask(ToolInstance instance, String ceTaskId, long timeoutMs, long pollIntervalMs) {
        if (ceTaskId == null || ceTaskId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ceTaskId required");
        }
        if (isDemoConfig(instance)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "演示配置无法查询 CE 任务");
        }
        String base = requireBaseUrl(instance);
        String token = tokenOf(instance);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 SonarQube Token（auth_config.token）");
        }
        RestClient client = client(base, token);
        long deadline = System.currentTimeMillis() + Math.max(timeoutMs, 10_000L);
        long interval = Math.max(pollIntervalMs, 2_000L);
        while (System.currentTimeMillis() < deadline) {
            try {
                Map<?, ?> body = client.get()
                        .uri("/api/ce/task?id={id}", ceTaskId.trim())
                        .retrieve()
                        .body(Map.class);
                Object taskObj = body == null ? null : body.get("task");
                if (taskObj instanceof Map<?, ?> task) {
                    String status = str(task.get("status"));
                    if (status != null) {
                        String upper = status.toUpperCase(Locale.ROOT);
                        if ("SUCCESS".equals(upper) || "FAILED".equals(upper) || "CANCELED".equals(upper)) {
                            if ("FAILED".equals(upper) || "CANCELED".equals(upper)) {
                                String err = str(task.get("errorMessage"));
                                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                                        "Sonar CE 任务" + upper + (err != null ? ": " + err : ""));
                            }
                            return upper;
                        }
                    }
                }
            } catch (ResponseStatusException e) {
                throw e;
            } catch (RestClientException e) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "查询 CE 任务失败: " + e.getMessage());
            }
            try {
                Thread.sleep(interval);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "等待 CE 任务被中断");
            }
        }
        throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "等待 Sonar CE 任务超时（" + (timeoutMs / 60000) + " 分钟）");
    }

    /**
     * 合并 queryOverrides 与旧版 issueTypes，默认只关注安全类。
     */
    @SuppressWarnings("unchecked")
    static QueryPlan resolveQueryPlan(Map<String, Object> auth) {
        Map<String, Object> overrides = Map.of();
        Object qo = auth.get("queryOverrides");
        if (qo instanceof Map<?, ?> m) {
            Map<String, Object> tmp = new LinkedHashMap<>();
            m.forEach((k, v) -> tmp.put(String.valueOf(k), v));
            overrides = tmp;
        }
        Map<String, Object> pullIssues = mapChild(overrides, "pullIssues");
        Map<String, Object> pullHotspots = mapChild(overrides, "pullHotspots");

        Set<String> types = new java.util.LinkedHashSet<>();
        Object typesObj = pullIssues.get("types");
        if (typesObj != null) {
            types.addAll(stringList(typesObj).stream()
                    .map(s -> s.toUpperCase(Locale.ROOT))
                    .toList());
        } else if (auth.get("issueTypes") != null) {
            // 兼容旧字段
            types.addAll(parseIssueTypes(str(auth.get("issueTypes"))));
        } else {
            types.add("VULNERABILITY");
        }

        boolean includeHotspots = true;
        if (pullIssues.containsKey("includeHotspots")) {
            Object ih = pullIssues.get("includeHotspots");
            includeHotspots = Boolean.TRUE.equals(ih) || "true".equalsIgnoreCase(String.valueOf(ih));
        } else if (types.contains("SECURITY_HOTSPOT") || types.contains("HOTSPOT")) {
            includeHotspots = true;
        }
        // types 里的 HOTSPOT 只表示要拉热点，不进 issues/search
        types.remove("SECURITY_HOTSPOT");
        types.remove("HOTSPOT");

        List<String> issueStatuses = stringList(pullIssues.get("statuses"));
        if (issueStatuses.isEmpty()) {
            issueStatuses = List.of("OPEN", "CONFIRMED", "REOPENED");
        } else {
            issueStatuses = issueStatuses.stream().map(s -> s.toUpperCase(Locale.ROOT)).toList();
        }

        // 平台等级：CRITICAL/HIGH/MEDIUM/LOW；空或全选表示不过滤
        List<String> severities = stringList(pullIssues.get("severities"));
        if (severities.isEmpty()) {
            severities = stringList(pullHotspots.get("severities"));
        }
        if (severities.isEmpty()) {
            severities = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
        } else {
            severities = severities.stream()
                    .map(s -> s.trim().toUpperCase(Locale.ROOT))
                    .filter(s -> Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(s))
                    .distinct()
                    .toList();
            if (severities.isEmpty()) {
                severities = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
            }
        }

        List<String> hotspotStatuses = stringList(pullHotspots.get("status"));
        if (hotspotStatuses.isEmpty()) {
            hotspotStatuses = stringList(pullHotspots.get("statuses"));
        }
        if (hotspotStatuses.isEmpty()) {
            hotspotStatuses = List.of("TO_REVIEW");
        } else {
            // /api/hotspots/search 的 status 每次只能传一个值；列表项里若带逗号也要拆开
            hotspotStatuses = hotspotStatuses.stream()
                    .flatMap(s -> Arrays.stream(s.split("\\s*,\\s*")))
                    .map(s -> s.trim().toUpperCase(Locale.ROOT))
                    .filter(s -> "TO_REVIEW".equals(s) || "REVIEWED".equals(s))
                    .distinct()
                    .toList();
            if (hotspotStatuses.isEmpty()) {
                hotspotStatuses = List.of("TO_REVIEW");
            }
        }

        Set<String> issueTypes = types.stream()
                .filter(t -> "VULNERABILITY".equals(t) || "BUG".equals(t) || "CODE_SMELL".equals(t))
                .collect(Collectors.toCollection(java.util.LinkedHashSet::new));
        return new QueryPlan(issueTypes, issueStatuses, includeHotspots, hotspotStatuses, severities);
    }

    private static Map<String, Object> mapChild(Map<String, Object> parent, String key) {
        Object v = parent.get(key);
        if (!(v instanceof Map<?, ?> m)) {
            return Map.of();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        m.forEach((k, val) -> out.put(String.valueOf(k), val));
        return out;
    }

    /** Issue types for /api/issues/search (excludes hotspots). */
    private static String issueTypesForSearch(Set<String> typeSet) {
        List<String> types = new ArrayList<>();
        if (typeSet.contains("VULNERABILITY")) {
            types.add("VULNERABILITY");
        }
        if (typeSet.contains("BUG")) {
            types.add("BUG");
        }
        if (typeSet.contains("CODE_SMELL")) {
            types.add("CODE_SMELL");
        }
        return String.join(",", types);
    }

    private static Set<String> parseIssueTypes(String types) {
        if (types == null || types.isBlank()) {
            return Set.of("VULNERABILITY", "SECURITY_HOTSPOT");
        }
        return stringList(types).stream()
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
    }

    @SuppressWarnings("unchecked")
    private PullSlice pullIssues(RestClient client, List<String> projectKeys, String branch,
                                 Set<String> types, List<String> statuses, List<String> platformSeverities,
                                 String updatedAfter) {
        String typesParam = issueTypesForSearch(types);
        if (typesParam.isEmpty()) {
            return new PullSlice(List.of(), updatedAfter);
        }
        String statusParam = statuses == null || statuses.isEmpty()
                ? "OPEN,CONFIRMED,REOPENED"
                : String.join(",", statuses);
        List<String> sonarSevs = toSonarSeverities(platformSeverities);
        boolean filterSeverity = !isAllPlatformSeverities(platformSeverities) && !sonarSevs.isEmpty();
        String severityParam = filterSeverity ? String.join(",", sonarSevs) : null;
        int pageSize = 500;
        int page = 1;
        List<Map<String, Object>> all = new ArrayList<>();
        String newestUpdate = updatedAfter;
        boolean omitSeveritiesParam = false;
        while (true) {
            final int p = page;
            final boolean omitSev = omitSeveritiesParam;
            Map<String, Object> body;
            try {
                // UriBuilder 挂到 baseUrl，参数只编码一次（含 projectKey 中的冒号）
                body = client.get().uri(ub -> {
                    var b = ub.path("/api/issues/search")
                            .queryParam("ps", pageSize)
                            .queryParam("p", p)
                            .queryParam("types", typesParam)
                            .queryParam("statuses", statusParam);
                    if (!omitSev && severityParam != null) {
                        b = b.queryParam("severities", severityParam);
                    }
                    if (branch != null && !branch.isBlank()) {
                        b = b.queryParam("branch", branch);
                    }
                    if (updatedAfter != null && !updatedAfter.isBlank()) {
                        b = b.queryParam("sinceLeakPeriod", "false")
                                .queryParam("createdAfter",
                                        updatedAfter.length() >= 10 ? updatedAfter.substring(0, 10) : updatedAfter);
                    }
                    if (!projectKeys.isEmpty()) {
                        // 逗号分隔多个 key；由 UriBuilder 编码冒号，逗号保持为分隔符语义
                        b = b.queryParam("componentKeys", String.join(",", projectKeys));
                    }
                    return b.build();
                }).retrieve().body(Map.class);
            } catch (RestClientException e) {
                // 部分旧版/定制 Sonar 可能不认 severities：去掉参数重试，靠二次过滤
                if (!omitSeveritiesParam && severityParam != null) {
                    omitSeveritiesParam = true;
                    page = 1;
                    all.clear();
                    newestUpdate = updatedAfter;
                    continue;
                }
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "SonarQube Issue 拉取失败: " + e.getMessage());
            }
            if (body == null) {
                break;
            }
            List<Map<String, Object>> issues = (List<Map<String, Object>>) body.getOrDefault("issues", List.of());
            for (Map<String, Object> issue : issues) {
                all.add(normalizeIssue(issue));
                newestUpdate = maxCursor(newestUpdate, str(issue.get("updateDate")));
            }
            Number total = (Number) body.get("total");
            int totalCount = total == null ? issues.size() : total.intValue();
            if (page * pageSize >= totalCount || issues.isEmpty()) {
                break;
            }
            page++;
            if (page > 200) {
                break;
            }
        }
        return new PullSlice(all, newestUpdate);
    }

    @SuppressWarnings("unchecked")
    private PullSlice pullHotspots(RestClient client, List<String> projectKeys, String branch,
                                   List<String> hotspotStatuses, String updatedAfter) {
        List<Map<String, Object>> all = new ArrayList<>();
        String newestUpdate = updatedAfter;
        List<String> keys = new ArrayList<>(projectKeys);
        if (keys.isEmpty()) {
            // hotspots/search 通常要求 projectKey：未配置时先列项目再逐个拉取（上限 50）
            try {
                // hotspots/search 要求 projectKey：未配置时先列项目再逐个拉取
                int page = 1;
                while (keys.size() < 50) {
                    Map<String, Object> body = client.get()
                            .uri("/api/projects/search?ps=50&p=" + page)
                            .retrieve()
                            .body(Map.class);
                    if (body == null) {
                        break;
                    }
                    List<Map<String, Object>> comps =
                            (List<Map<String, Object>>) body.getOrDefault("components", List.of());
                    for (Map<String, Object> c : comps) {
                        String k = str(c.get("key"));
                        if (k != null) {
                            keys.add(k);
                        }
                        if (keys.size() >= 50) {
                            break;
                        }
                    }
                    Object totalObj = pagingTotal(body);
                    int totalCount = totalObj instanceof Number n ? n.intValue() : comps.size();
                    if (page * 50 >= totalCount || comps.isEmpty()) {
                        break;
                    }
                    page++;
                }
            } catch (RestClientException e) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                        "SonarQube Hotspot 拉取前获取项目失败: " + e.getMessage());
            }
        }
        if (keys.isEmpty()) {
            return new PullSlice(all, newestUpdate);
        }
        List<String> statuses = hotspotStatuses == null || hotspotStatuses.isEmpty()
                ? List.of("TO_REVIEW")
                : hotspotStatuses;
        // SonarQube：status 参数每次只能取 TO_REVIEW 或 REVIEWED 之一，不能逗号拼接
        for (String projectKey : keys) {
            for (String status : statuses) {
                int page = 1;
                int pageSize = 500;
                while (true) {
                    final int p = page;
                    Map<String, Object> body;
                    try {
                        // 26.x 必填 project；旧版只认 projectKey。两个都带，避免只写一个就 400。
                        body = client.get().uri(ub -> {
                            var b = ub.path("/api/hotspots/search")
                                    .queryParam("ps", pageSize)
                                    .queryParam("p", p)
                                    .queryParam("status", status)
                                    .queryParam("project", projectKey)
                                    .queryParam("projectKey", projectKey);
                            if (branch != null && !branch.isBlank()) {
                                b = b.queryParam("branch", branch);
                            }
                            return b.build();
                        }).retrieve().body(Map.class);
                    } catch (RestClientException e) {
                        throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                                "SonarQube Hotspot 拉取失败: " + e.getMessage());
                    }
                    if (body == null) {
                        break;
                    }
                    List<Map<String, Object>> hotspots =
                            (List<Map<String, Object>>) body.getOrDefault("hotspots", List.of());
                    for (Map<String, Object> hs : hotspots) {
                        String created = str(hs.get("creationDate"));
                        String updated = str(hs.get("updateDate"));
                        if (updatedAfter != null && !updatedAfter.isBlank()) {
                            String cmp = updated != null ? updated : created;
                            if (cmp != null && cmp.compareTo(updatedAfter) < 0) {
                                continue;
                            }
                        }
                        all.add(normalizeHotspot(hs));
                        newestUpdate = maxCursor(newestUpdate, updated != null ? updated : created);
                    }
                    Object totalObj = pagingTotal(body);
                    int totalCount = totalObj instanceof Number n ? n.intValue() : hotspots.size();
                    if (page * pageSize >= totalCount || hotspots.isEmpty()) {
                        break;
                    }
                    page++;
                    if (page > 200) {
                        break;
                    }
                }
            }
        }
        return new PullSlice(all, newestUpdate);
    }

    private List<Map<String, Object>> normalizeAll(List<Map<String, Object>> raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> m : raw) {
            if ("SECURITY_HOTSPOT".equalsIgnoreCase(str(m.get("type"))) || m.containsKey("vulnerabilityProbability")) {
                out.add(normalizeHotspot(m));
            } else {
                out.add(normalizeIssue(m));
            }
        }
        return out;
    }

    private Map<String, Object> normalizeIssue(Map<String, Object> issue) {
        Map<String, Object> m = new LinkedHashMap<>();
        String key = str(issue.get("key"));
        String project = str(issue.get("project"));
        m.put("key", project != null && key != null && !key.contains(":") ? project + ":" + key : key);
        m.put("message", str(issue.get("message")) != null ? str(issue.get("message")) : str(issue.get("title")));
        m.put("severity", mapSeverity(str(issue.get("severity"))));
        m.put("rule", str(issue.get("rule")));
        String component = str(issue.get("component"));
        Object line = issue.get("line");
        if (component != null && line != null) {
            m.put("component", component + ":" + line);
        } else if (component != null) {
            m.put("component", component);
        } else {
            m.put("component", str(issue.get("location")));
        }
        m.put("type", str(issue.get("type")) != null ? str(issue.get("type")) : "VULNERABILITY");
        if (project != null) {
            m.put("sonarProjectKey", project);
            m.put("project", project);
        }
        copyAssetRefs(issue, m);
        return m;
    }

    private Map<String, Object> normalizeHotspot(Map<String, Object> hs) {
        Map<String, Object> m = new LinkedHashMap<>();
        String key = str(hs.get("key"));
        String project = str(hs.get("project"));
        m.put("key", project != null && key != null && !key.contains(":") ? project + ":hotspot:" + key : "hotspot:" + key);
        String message = str(hs.get("message"));
        if (message == null) {
            message = str(hs.get("securityCategory"));
        }
        m.put("message", message != null ? message : "Security Hotspot");
        m.put("severity", mapHotspotProbability(str(hs.get("vulnerabilityProbability"))));
        m.put("rule", str(hs.get("ruleKey")) != null ? str(hs.get("ruleKey")) : str(hs.get("rule")));
        String component = str(hs.get("component"));
        Object line = hs.get("line");
        if (component != null && line != null) {
            m.put("component", component + ":" + line);
        } else if (component != null) {
            m.put("component", component);
        }
        m.put("type", "SECURITY_HOTSPOT");
        if (project != null) {
            m.put("sonarProjectKey", project);
            m.put("project", project);
        }
        copyAssetRefs(hs, m);
        return m;
    }

    private static void copyAssetRefs(Map<String, Object> src, Map<String, Object> dest) {
        if (src.get("projectAssetId") != null) {
            dest.put("projectAssetId", src.get("projectAssetId"));
        }
        if (src.get("appSystemId") != null) {
            dest.put("appSystemId", src.get("appSystemId"));
        }
        if (src.get("appSubsystemId") != null) {
            dest.put("appSubsystemId", src.get("appSubsystemId"));
        }
    }

    static String mapSeverity(String raw) {
        if (raw == null || raw.isBlank()) {
            return "MEDIUM";
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "BLOCKER", "CRITICAL" -> "CRITICAL";
            case "MAJOR", "HIGH" -> "HIGH";
            case "MINOR", "MEDIUM" -> "MEDIUM";
            case "INFO", "LOW" -> "LOW";
            default -> raw.trim().toUpperCase(Locale.ROOT);
        };
    }

    static String mapHotspotProbability(String raw) {
        if (raw == null || raw.isBlank()) {
            return "MEDIUM";
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "HIGH" -> "HIGH";
            case "MEDIUM" -> "MEDIUM";
            case "LOW" -> "LOW";
            default -> "MEDIUM";
        };
    }

    /** 平台等级 → Sonar issues/search 的 severities 参数 */
    static List<String> toSonarSeverities(List<String> platformLevels) {
        if (platformLevels == null || platformLevels.isEmpty()) {
            return List.of();
        }
        Set<String> out = new java.util.LinkedHashSet<>();
        for (String p : platformLevels) {
            if (p == null || p.isBlank()) {
                continue;
            }
            switch (p.trim().toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> {
                    out.add("BLOCKER");
                    out.add("CRITICAL");
                }
                case "HIGH" -> {
                    out.add("MAJOR");
                    out.add("HIGH");
                }
                case "MEDIUM" -> {
                    out.add("MINOR");
                    out.add("MEDIUM");
                }
                case "LOW" -> {
                    out.add("INFO");
                    out.add("LOW");
                }
                default -> {
                }
            }
        }
        return new ArrayList<>(out);
    }

    static boolean isAllPlatformSeverities(List<String> levels) {
        if (levels == null || levels.isEmpty()) {
            return true;
        }
        Set<String> set = levels.stream()
                .filter(Objects::nonNull)
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .collect(Collectors.toSet());
        return set.containsAll(Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW"));
    }

    /**
     * 二次过滤：按归一化后的平台等级筛选（Issue + Hotspot 共用）。
     * 全选或空列表不过滤。
     */
    static List<Map<String, Object>> filterByPlatformSeverity(List<Map<String, Object>> items,
                                                              List<String> platformSeverities) {
        if (items == null || items.isEmpty() || isAllPlatformSeverities(platformSeverities)) {
            return items == null ? List.of() : items;
        }
        Set<String> allow = platformSeverities.stream()
                .filter(Objects::nonNull)
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .collect(Collectors.toCollection(java.util.LinkedHashSet::new));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> m : items) {
            String sev = str(m.get("severity"));
            if (sev != null && allow.contains(sev.toUpperCase(Locale.ROOT))) {
                out.add(m);
            }
        }
        return out;
    }

    private RestClient client(String baseUrl, String token) {
        RestClient.Builder b = restClientBuilder.baseUrl(trimSlash(baseUrl))
                .defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE);
        if (token != null && !token.isBlank()) {
            String basic = Base64.getEncoder().encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
            b = b.defaultHeader("Authorization", "Basic " + basic);
        }
        return b.build();
    }

    private static String requireBaseUrl(ToolInstance instance) {
        if (instance.getBaseUrl() == null || instance.getBaseUrl().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "SonarQube baseUrl required");
        }
        return instance.getBaseUrl().trim();
    }

    private static String tokenOf(ToolInstance instance) {
        Map<String, Object> auth = instance.getAuthConfig();
        if (auth == null) {
            return null;
        }
        Object t = auth.get("token");
        if (t == null) {
            t = auth.get("apiToken");
        }
        return t == null ? null : String.valueOf(t).trim();
    }

    private static String trimSlash(String url) {
        String u = url.trim();
        while (u.endsWith("/")) {
            u = u.substring(0, u.length() - 1);
        }
        return u;
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }

    private static String maxCursor(String a, String b) {
        if (b == null || b.isBlank()) {
            return a;
        }
        if (a == null || a.isBlank() || b.compareTo(a) > 0) {
            return b;
        }
        return a;
    }

    @SuppressWarnings("unchecked")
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
        if (s.isEmpty()) {
            return List.of();
        }
        return List.of(s.split("\\s*,\\s*"));
    }

    private record PullSlice(List<Map<String, Object>> items, String newestUpdate) {
    }

    record QueryPlan(Set<String> issueTypes, List<String> issueStatuses,
                     boolean includeHotspots, List<String> hotspotStatuses,
                     List<String> severities) {
    }
}
