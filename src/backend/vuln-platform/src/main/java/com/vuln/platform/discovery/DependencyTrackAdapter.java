package com.vuln.platform.discovery;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.ToolInstance;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriUtils;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Dependency-Track 4.x：按「模块名称（模块编码）+ 模块版本」查找或创建项目，再拉取发现。
 */
@Component
public class DependencyTrackAdapter implements ToolAdapter {

    private static final ParameterizedTypeReference<Map<String, Object>> MAP =
            new ParameterizedTypeReference<>() {};
    private static final ParameterizedTypeReference<List<Map<String, Object>>> LIST =
            new ParameterizedTypeReference<>() {};

    private final RestClient.Builder restClientBuilder;

    public DependencyTrackAdapter(RestClient.Builder restClientBuilder) {
        this.restClientBuilder = restClientBuilder;
    }

    @Override
    public String adapterCode() {
        return "dependency-track";
    }

    @Override
    public String supportedSourceType() {
        return "SCA";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        client(instance).get()
                .uri("/api/v1/project?pageNumber=1&pageSize=1")
                .retrieve()
                .toBodilessEntity();
    }

    @Override
    public List<Map<String, Object>> listRemoteProjects(ToolInstance instance, String query) {
        RestClient http = client(instance);
        List<Map<String, Object>> out = new ArrayList<>();
        int page = 1;
        int total = Integer.MAX_VALUE;
        while (out.size() < total && page <= 20) {
            int current = page;
            var response = http.get()
                    .uri("/api/v1/project?pageNumber=" + current + "&pageSize=100")
                    .retrieve()
                    .toEntity(LIST);
            List<Map<String, Object>> batch = response.getBody() == null ? List.of() : response.getBody();
            String totalHeader = response.getHeaders().getFirst("X-Total-Count");
            if (totalHeader != null && !totalHeader.isBlank()) {
                try {
                    total = Integer.parseInt(totalHeader.trim());
                } catch (NumberFormatException ignored) {
                    total = out.size() + batch.size();
                }
            } else {
                total = out.size() + batch.size();
            }
            for (Map<String, Object> project : batch) {
                String name = text(project.get("name"));
                String version = text(project.get("version"));
                String label = version == null ? name : name + " " + version;
                if (query != null && !query.isBlank()
                        && (label == null || !label.toLowerCase(Locale.ROOT).contains(query.trim().toLowerCase(Locale.ROOT)))) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("key", text(project.get("uuid")));
                row.put("name", label);
                out.add(row);
            }
            if (batch.isEmpty()) {
                break;
            }
            page++;
        }
        return out;
    }

    @Override
    public List<AdapterCapability> listCapabilities() {
        return List.of(
                new AdapterCapability(
                        "testConnection", "试连接", "用 API Key 读取项目列表",
                        true, false, "GET", "/api/v1/project",
                        List.of(), Map.of()),
                new AdapterCapability(
                        "lookupProject", "按模块定位项目", "名称是模块名称（模块编码），版本是模块版本",
                        true, false, "GET", "/api/v1/project/lookup",
                        List.of("name", "version"), Map.of()),
                new AdapterCapability(
                        "createProject", "创建项目", "找不到同名同版本项目时创建，并用模块编码打标签",
                        true, false, "PUT", "/api/v1/project",
                        List.of(), Map.of()),
                new AdapterCapability(
                        "uploadBom", "上传 SBOM", "把 CycloneDX 物料清单传到模块对应的项目",
                        true, false, "POST", "/api/v1/bom",
                        List.of(), Map.of()),
                new AdapterCapability(
                        "pullFindings", "拉取发现", "跳过误报、不受影响、已抑制和 INFO",
                        true, false, "GET", "/api/v1/finding/project/{uuid}",
                        List.of(), Map.of()));
    }

    @Override
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            return new PullResult(new ArrayList<>(suppliedPayloads), null);
        }
        String projectName = authText(instance, "dtProjectName");
        String version = authText(instance, "dtProjectVersion");
        String moduleCode = authText(instance, "dtModuleCode");
        if (projectName == null || version == null || moduleCode == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择系统模块及其版本");
        }
        RestClient http = client(instance);
        Map<String, Object> project = findOrCreate(http, projectName, version, moduleCode);
        String uuid = text(project.get("uuid"));
        if (uuid == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Dependency-Track 未返回项目编号");
        }
        writeProperties(http, uuid, instance);
        List<Map<String, Object>> findings = http.get()
                .uri("/api/v1/finding/project/" + UriUtils.encodePathSegment(uuid, StandardCharsets.UTF_8))
                .retrieve()
                .body(LIST);
        List<Map<String, Object>> payloads = new ArrayList<>();
        if (findings != null) {
            for (Map<String, Object> finding : findings) {
                Map<String, Object> payload = toPayload(uuid, finding, instance);
                if (payload != null) {
                    payloads.add(payload);
                }
            }
        }
        return new PullResult(payloads, null);
    }

    /**
     * 按任务上的模块名称、编码和版本定位项目，上传 CycloneDX SBOM，并等到清单处理完成。
     */
    public void uploadBom(ToolInstance instance, byte[] content, String filename) {
        if (content == null || content.length == 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择 SBOM 文件");
        }
        String safeName = filename == null || filename.isBlank() ? "bom.json" : filename.trim();
        byte[] bom = content;
        if (isMavenPom(content, safeName)) {
            bom = pomToCycloneDx(content);
            safeName = "bom.json";
        } else if (isSpdx(content)) {
            bom = spdxToCycloneDx(content);
            safeName = "bom.json";
        }
        String lower = safeName.toLowerCase(Locale.ROOT);
        if (!(lower.endsWith(".json") || lower.endsWith(".xml") || lower.endsWith(".spdx"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请上传 CycloneDX 的 JSON、XML，或带依赖版本的 pom.xml");
        }
        String projectName = authText(instance, "dtProjectName");
        String version = authText(instance, "dtProjectVersion");
        String moduleCode = authText(instance, "dtModuleCode");
        if (projectName == null || version == null || moduleCode == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择系统模块及其版本");
        }
        RestClient http = client(instance);
        Map<String, Object> project = findOrCreate(http, projectName, version, moduleCode);
        String uuid = text(project.get("uuid"));
        if (uuid == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Dependency-Track 未返回项目编号");
        }
        writeProperties(http, uuid, instance);
        String uploadName = safeName;
        ByteArrayResource resource = new ByteArrayResource(bom) {
            @Override
            public String getFilename() {
                return uploadName;
            }
        };
        MultiValueMap<String, Object> form = new LinkedMultiValueMap<>();
        form.add("project", uuid);
        form.add("bom", resource);
        Map<String, Object> accepted;
        try {
            accepted = http.post()
                    .uri("/api/v1/bom")
                    .contentType(MediaType.MULTIPART_FORM_DATA)
                    .body(form)
                    .retrieve()
                    .body(MAP);
        } catch (RestClientResponseException e) {
            throw dependencyTrackError(e);
        }
        String token = accepted == null ? null : text(accepted.get("token"));
        if (token == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Dependency-Track 未返回 SBOM 处理编号");
        }
        waitUntilProcessed(http, token);
        waitForAnalysis(http, uuid);
    }

    private static boolean isMavenPom(byte[] content, String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith("pom.xml") || lower.equals("pom.xml")) {
            return true;
        }
        String head = new String(content, 0, Math.min(content.length, 800), StandardCharsets.UTF_8);
        return head.contains("<project") && head.contains("<modelVersion>") && !head.contains("CycloneDX");
    }

    private static boolean isSpdx(byte[] content) {
        String head = new String(content, 0, Math.min(content.length, 4000), StandardCharsets.UTF_8);
        return head.contains("spdxVersion") && !head.contains("\"bomFormat\"");
    }

    private static byte[] spdxToCycloneDx(byte[] spdx) {
        JsonNode root;
        try {
            root = new ObjectMapper().readTree(spdx);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "SPDX JSON 无法解析");
        }
        JsonNode packages = root.get("packages");
        List<Map<String, Object>> components = new ArrayList<>();
        if (packages != null && packages.isArray()) {
            for (JsonNode pkg : packages) {
                String name = jsonText(pkg.get("name"));
                String version = jsonText(pkg.get("versionInfo"));
                if (name == null || version == null) {
                    continue;
                }
                String purl = null;
                String cpe = null;
                JsonNode refs = pkg.get("externalRefs");
                if (refs != null && refs.isArray()) {
                    for (JsonNode ref : refs) {
                        String type = jsonText(ref.get("referenceType"));
                        String locator = jsonText(ref.get("referenceLocator"));
                        if (type == null || locator == null) {
                            continue;
                        }
                        if ("purl".equalsIgnoreCase(type)) {
                            purl = locator;
                        } else if (type.toLowerCase(Locale.ROOT).contains("cpe23")) {
                            cpe = locator;
                        }
                    }
                }
                Map<String, Object> component = new LinkedHashMap<>();
                component.put("type", "library");
                component.put("name", name);
                component.put("version", version);
                component.put("bom-ref", purl != null ? purl : name + "@" + version);
                if (purl != null) {
                    component.put("purl", purl);
                }
                if (cpe != null) {
                    component.put("cpe", cpe);
                }
                components.add(component);
            }
        }
        if (components.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "SPDX 里没有带版本号的组件");
        }
        Map<String, Object> bom = new LinkedHashMap<>();
        bom.put("bomFormat", "CycloneDX");
        bom.put("specVersion", "1.5");
        bom.put("version", 1);
        bom.put("components", components);
        try {
            return new ObjectMapper().writeValueAsBytes(bom);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "SPDX 无法转成 CycloneDX");
        }
    }

    private static String jsonText(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        String text = node.asText().trim();
        return text.isEmpty() ? null : text;
    }

    private static byte[] pomToCycloneDx(byte[] pom) {
        Document document;
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setExpandEntityReferences(false);
            document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(pom));
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "pom.xml 无法解析");
        }
        NodeList dependencies = document.getElementsByTagName("dependency");
        StringBuilder json = new StringBuilder();
        json.append("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"components\":[");
        Map<String, String> properties = pomProperties(document);
        int count = 0;
        for (int i = 0; i < dependencies.getLength(); i++) {
            if (!(dependencies.item(i) instanceof Element dependency)) {
                continue;
            }
            if (insideDependencyManagement(dependency)) {
                continue;
            }
            String group = childText(dependency, "groupId");
            String artifact = childText(dependency, "artifactId");
            String version = resolveProperty(childText(dependency, "version"), properties);
            if (group == null || artifact == null || version == null || version.startsWith("${")) {
                continue;
            }
            if (count > 0) {
                json.append(',');
            }
            String purl = "pkg:maven/" + group + "/" + artifact + "@" + version;
            String cpe = "cpe:2.3:a:*:" + cpePart(artifact) + ":" + cpePart(version) + ":*:*:*:*:*:*:*";
            json.append("{\"type\":\"library\",\"group\":").append(jsonString(group))
                    .append(",\"name\":").append(jsonString(artifact))
                    .append(",\"version\":").append(jsonString(version))
                    .append(",\"purl\":").append(jsonString(purl))
                    .append(",\"cpe\":").append(jsonString(cpe))
                    .append(",\"bom-ref\":").append(jsonString(purl))
                    .append('}');
            count++;
        }
        if (count == 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "pom.xml 里没有带具体版本号的依赖");
        }
        json.append("]}");
        return json.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static boolean insideDependencyManagement(Element dependency) {
        org.w3c.dom.Node node = dependency.getParentNode();
        while (node != null) {
            if (node instanceof Element element && "dependencyManagement".equals(element.getTagName())) {
                return true;
            }
            node = node.getParentNode();
        }
        return false;
    }

    private static String childText(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0 || nodes.item(0).getTextContent() == null) {
            return null;
        }
        String text = nodes.item(0).getTextContent().trim();
        return text.isEmpty() ? null : text;
    }

    private static String jsonString(String value) {
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    private static ResponseStatusException dependencyTrackError(RestClientResponseException e) {
        String body = e.getResponseBodyAsString();
        String detail = body == null ? "" : body.replaceAll("\\s+", " ").trim();
        if (detail.length() > 240) {
            detail = detail.substring(0, 240);
        }
        String message = "Dependency-Track 拒绝了物料清单";
        if (!detail.isEmpty()) {
            message = message + "：" + detail;
        }
        return new ResponseStatusException(HttpStatus.BAD_GATEWAY, message);
    }

    private void waitUntilProcessed(RestClient http, String token) {
        String uri = "/api/v1/bom/token/" + UriUtils.encodePathSegment(token, StandardCharsets.UTF_8);
        for (int i = 0; i < 40; i++) {
            Map<String, Object> status = http.get().uri(uri).retrieve().body(MAP);
            if (status != null && Boolean.FALSE.equals(status.get("processing"))) {
                return;
            }
            try {
                Thread.sleep(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "等待 SBOM 处理时被中断");
            }
        }
        throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "SBOM 仍在处理，请稍后重新执行以拉取漏洞");
    }

    /**
     * 清单导入完成不等于漏洞已匹配。触发分析后再拉，避免任务先结束、结果仍是 0。
     */
    private void waitForAnalysis(RestClient http, String projectUuid) {
        String project = UriUtils.encodePathSegment(projectUuid, StandardCharsets.UTF_8);
        try {
            http.post().uri("/api/v1/finding/project/" + project + "/analyze").retrieve().toBodilessEntity();
        } catch (RestClientResponseException ignored) {
            // 分析接口偶发拒绝时仍继续轮询已有结果。
        }
        int previous = -1;
        int stable = 0;
        for (int i = 0; i < 20; i++) {
            sleepQuietly();
            int count = vulnerabilityCount(http, project);
            if (count > 0 && count == previous) {
                stable++;
                if (stable >= 2) {
                    return;
                }
            } else {
                stable = 0;
            }
            previous = count;
        }
    }

    private static int vulnerabilityCount(RestClient http, String encodedProjectUuid) {
        try {
            Map<String, Object> metrics = http.get()
                    .uri("/api/v1/metrics/project/" + encodedProjectUuid + "/current")
                    .retrieve()
                    .body(MAP);
            if (metrics == null || metrics.get("vulnerabilities") == null) {
                return 0;
            }
            return Integer.parseInt(String.valueOf(metrics.get("vulnerabilities")));
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private static void sleepQuietly() {
        try {
            Thread.sleep(3000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "等待漏洞分析时被中断");
        }
    }

    private static Map<String, String> pomProperties(Document document) {
        Map<String, String> properties = new LinkedHashMap<>();
        NodeList blocks = document.getElementsByTagName("properties");
        for (int i = 0; i < blocks.getLength(); i++) {
            if (!(blocks.item(i) instanceof Element block)) {
                continue;
            }
            org.w3c.dom.Node child = block.getFirstChild();
            while (child != null) {
                if (child instanceof Element property && property.getTextContent() != null) {
                    String value = property.getTextContent().trim();
                    if (!value.isEmpty()) {
                        properties.put(property.getTagName(), value);
                    }
                }
                child = child.getNextSibling();
            }
        }
        return properties;
    }

    private static String resolveProperty(String value, Map<String, String> properties) {
        if (value == null || !value.startsWith("${") || !value.endsWith("}")) {
            return value;
        }
        String key = value.substring(2, value.length() - 1).trim();
        String resolved = properties.get(key);
        return resolved == null || resolved.isBlank() ? value : resolved.trim();
    }

    private static String cpePart(String raw) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = Character.toLowerCase(raw.charAt(i));
            if (Character.isLetterOrDigit(c) || c == '.' || c == '_' || c == '-') {
                out.append(c);
            } else {
                out.append('_');
            }
        }
        return out.toString();
    }

    private Map<String, Object> findOrCreate(RestClient http, String name, String version, String moduleCode) {
        Map<String, Object> found = lookup(http, name, version);
        if (found != null) {
            return found;
        }
        Map<String, Object> tagged = findByTag(http, moduleCode, version);
        if (tagged != null) {
            String currentName = text(tagged.get("name"));
            if (currentName == null || !currentName.equals(name)) {
                Map<String, Object> update = new LinkedHashMap<>();
                update.put("uuid", tagged.get("uuid"));
                update.put("name", name);
                update.put("version", version);
                Map<String, Object> updated = http.post()
                        .uri("/api/v1/project")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(update)
                        .retrieve()
                        .body(MAP);
                return updated == null ? tagged : updated;
            }
            return tagged;
        }
        Map<String, Object> create = new LinkedHashMap<>();
        create.put("name", name);
        create.put("version", version);
        create.put("classifier", "APPLICATION");
        create.put("active", true);
        create.put("tags", List.of(Map.of("name", moduleCode)));
        Map<String, Object> created = http.put()
                .uri("/api/v1/project")
                .contentType(MediaType.APPLICATION_JSON)
                .body(create)
                .retrieve()
                .body(MAP);
        if (created == null || text(created.get("uuid")) == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "创建 Dependency-Track 项目失败");
        }
        return created;
    }

    private Map<String, Object> lookup(RestClient http, String name, String version) {
        String uri = "/api/v1/project/lookup?name="
                + UriUtils.encodeQueryParam(name, StandardCharsets.UTF_8)
                + "&version=" + UriUtils.encodeQueryParam(version, StandardCharsets.UTF_8);
        try {
            return http.get().uri(uri).retrieve().body(MAP);
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() == 404) {
                return null;
            }
            throw e;
        }
    }

    private Map<String, Object> findByTag(RestClient http, String moduleCode, String version) {
        String uri = "/api/v1/project/tag/"
                + UriUtils.encodePathSegment(moduleCode, StandardCharsets.UTF_8)
                + "?pageNumber=1&pageSize=100";
        List<Map<String, Object>> projects;
        try {
            projects = http.get().uri(uri).retrieve().body(LIST);
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() == 404) {
                return null;
            }
            throw e;
        }
        if (projects == null) {
            return null;
        }
        for (Map<String, Object> project : projects) {
            String remoteVersion = text(project.get("version"));
            if (version.equals(remoteVersion == null ? "" : remoteVersion)) {
                return project;
            }
        }
        return null;
    }

    private void writeProperties(RestClient http, String uuid, ToolInstance instance) {
        putProperty(http, uuid, "appSystemId", authText(instance, "appSystemId"));
        putProperty(http, uuid, "appSubsystemId", authText(instance, "appSubsystemId"));
        putProperty(http, uuid, "projectAssetId", authText(instance, "projectAssetId"));
    }

    private void putProperty(RestClient http, String uuid, String name, String value) {
        if (value == null) {
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("groupName", "buque");
        body.put("propertyName", name);
        body.put("propertyValue", value);
        body.put("propertyType", "STRING");
        try {
            http.post()
                    .uri("/api/v1/project/" + UriUtils.encodePathSegment(uuid, StandardCharsets.UTF_8) + "/property")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientResponseException ignored) {
            // 属性已存在或对方拒绝重复写入时，不中断拉取。
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> toPayload(String projectUuid, Map<String, Object> finding, ToolInstance instance) {
        Map<String, Object> analysis = map(finding.get("analysis"));
        if (analysis != null) {
            if (Boolean.TRUE.equals(analysis.get("isSuppressed"))) {
                return null;
            }
            String state = text(analysis.get("state"));
            if ("FALSE_POSITIVE".equalsIgnoreCase(state) || "NOT_AFFECTED".equalsIgnoreCase(state)) {
                return null;
            }
        }
        Map<String, Object> vulnerability = map(finding.get("vulnerability"));
        Map<String, Object> component = map(finding.get("component"));
        if (vulnerability == null) {
            return null;
        }
        String severity = text(vulnerability.get("severity"));
        if (severity != null && "INFO".equalsIgnoreCase(severity)) {
            return null;
        }
        String vulnId = text(vulnerability.get("vulnId"));
        String source = text(vulnerability.get("source"));
        if (vulnId == null) {
            return null;
        }
        String compName = component == null ? null : text(component.get("name"));
        String compVersion = component == null ? null : text(component.get("version"));
        String purl = component == null ? null : text(component.get("purl"));
        String identity = purl != null ? purl : ((compName == null ? "component" : compName) + "@" + (compVersion == null ? "" : compVersion));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("key", projectUuid + ":" + identity + ":" + (source == null ? "" : source) + ":" + vulnId);
        payload.put("message", compName == null ? vulnId : vulnId + " " + compName);
        payload.put("severity", "UNASSIGNED".equalsIgnoreCase(severity) || severity == null ? "LOW" : severity);
        payload.put("rule", source == null ? vulnId : source + ":" + vulnId);
        payload.put("cveId", vulnId.startsWith("CVE-") ? vulnId : null);
        payload.put("ghsaId", ghsaOf(vulnId, vulnerability));
        payload.put("component", purl != null ? purl : identity);
        payload.put("componentName", compName);
        payload.put("affectedVersionRange", compVersion);
        payload.put("fingerprint", purl);
        payload.put("description", text(vulnerability.get("description")));
        payload.put("remediation", text(vulnerability.get("recommendation")));
        payload.put("cweId", cweOf(vulnerability.get("cwe")));
        Object cvss = vulnerability.get("cvssV3BaseScore");
        if (cvss == null) {
            cvss = vulnerability.get("cvssV2BaseScore");
        }
        payload.put("cvssScore", cvss);
        payload.put("type", "SCA");
        payload.put("sourceTypeCode", "SCA");
        payload.put("projectAssetId", authText(instance, "projectAssetId"));
        payload.put("appSystemId", authText(instance, "appSystemId"));
        payload.put("appSubsystemId", authText(instance, "appSubsystemId"));
        return payload;
    }

    @SuppressWarnings("unchecked")
    private static String ghsaOf(String vulnId, Map<String, Object> vulnerability) {
        if (vulnId.startsWith("GHSA-")) {
            return vulnId;
        }
        Object aliases = vulnerability.get("aliases");
        if (!(aliases instanceof List<?> list)) {
            return null;
        }
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> alias)) {
                continue;
            }
            String id = text(alias.get("vulnId"));
            if (id != null && id.startsWith("GHSA-")) {
                return id;
            }
        }
        return null;
    }

    private static String cweOf(Object cwe) {
        if (cwe == null) {
            return null;
        }
        if (cwe instanceof Map<?, ?> map) {
            Object id = map.get("cweId");
            if (id == null) {
                return null;
            }
            String text = String.valueOf(id).trim();
            if (text.isEmpty()) {
                return null;
            }
            return text.startsWith("CWE-") ? text : "CWE-" + text;
        }
        String text = String.valueOf(cwe).trim();
        return text.isEmpty() ? null : text;
    }

    private RestClient client(ToolInstance instance) {
        String base = instance.getBaseUrl() == null ? "" : instance.getBaseUrl().trim();
        if (base.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写 Dependency-Track 地址");
        }
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String apiKey = authText(instance, "apiKey");
        if (apiKey == null) {
            apiKey = authText(instance, "token");
        }
        if (apiKey == null || "******".equals(apiKey)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请配置 Dependency-Track API Key（auth_config.apiKey）");
        }
        return restClientBuilder.baseUrl(base)
                .defaultHeader("X-Api-Key", apiKey)
                .build();
    }

    private static String authText(ToolInstance instance, String key) {
        Map<String, Object> auth = instance.getAuthConfig();
        if (auth == null) {
            return null;
        }
        return text(auth.get(key));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return null;
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String s = String.valueOf(value).trim();
        return s.isEmpty() || "null".equals(s) ? null : s;
    }
}
