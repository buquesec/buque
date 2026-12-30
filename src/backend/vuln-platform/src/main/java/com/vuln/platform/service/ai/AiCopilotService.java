package com.vuln.platform.service.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.AiProviderConfig;
import com.vuln.platform.domain.AiSuggestion;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AiProviderConfigRepository;
import com.vuln.platform.repository.AiSuggestionRepository;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.RegulatoryCatalog;
import com.vuln.platform.service.VulnManagementService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AiCopilotService {

    public static final long CONFIG_ID = 1L;

    private final AiProviderConfigRepository configRepository;
    private final AiSuggestionRepository suggestionRepository;
    private final LlmClient llmClient;
    private final VulnManagementService vulnManagementService;
    private final MenuPermissionService menuPermissionService;
    private final ObjectMapper objectMapper;
    private final AiPromptService aiPromptService;

    @Value("${vuln.ai.enabled:true}")
    private boolean envEnabled;
    @Value("${vuln.ai.base-url:}")
    private String envBaseUrl;
    @Value("${vuln.ai.api-key:}")
    private String envApiKey;
    @Value("${vuln.ai.model:gpt-4o-mini}")
    private String envModel;
    @Value("${vuln.ai.auth-type:BEARER}")
    private String envAuthType;

    public Map<String, Object> configView() {
        AiProviderConfig cfg = requireConfig();
        ResolvedLlm llm = resolveLlm(cfg);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", cfg.isEnabled());
        m.put("baseUrl", nz(cfg.getBaseUrl()));
        m.put("model", firstNonBlank(cfg.getModel(), envModel, "gpt-4o-mini"));
        m.put("authType", normalizeAuth(firstNonBlank(cfg.getAuthType(), envAuthType, LlmClient.AUTH_BEARER)));
        m.put("extraHeaders", prettyExtra(cfg.getExtraHeaders()));
        m.put("apiKeyMasked", maskKey(cfg.getApiKey()));
        m.put("apiKeyConfigured", !isBlank(cfg.getApiKey()) || !isBlank(envApiKey));
        m.put("envFallback", llm.fromEnv() && isBlank(cfg.getApiKey()));
        m.put("ready", llm.endpoint().ready());
        String shownUrl = firstNonBlank(cfg.getBaseUrl(), llm.endpoint().baseUrl());
        m.put("resolvedEndpoint", isBlank(shownUrl) ? "" : LlmClient.completionsUrl(shownUrl));
        return m;
    }

    public Map<String, Object> featureStatus() {
        return Map.of("enabled", requireConfig().isEnabled());
    }

    @Transactional
    public Map<String, Object> updateConfig(Map<String, Object> body, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        AiProviderConfig cfg = requireConfig();
        if (body.get("enabled") != null) {
            cfg.setEnabled(asBoolean(body.get("enabled")));
        }
        if (body.containsKey("baseUrl")) {
            cfg.setBaseUrl(nz(str(body.get("baseUrl"))));
        }
        if (body.containsKey("model")) {
            String model = nz(str(body.get("model")));
            cfg.setModel(model.isEmpty() ? "gpt-4o-mini" : model);
        }
        if (body.containsKey("authType")) {
            cfg.setAuthType(normalizeAuth(str(body.get("authType"))));
        }
        if (body.containsKey("extraHeaders")) {
            try {
                Map<String, String> headers = LlmClient.parseExtraHeaders(body.get("extraHeaders"), objectMapper);
                cfg.setExtraHeaders(LlmClient.extraHeadersJson(headers, objectMapper));
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
            }
        }
        if (body.containsKey("apiKey")) {
            String key = str(body.get("apiKey"));
            if (!isBlank(key) && !looksMasked(key)) {
                cfg.setApiKey(key.trim());
            }
        }
        cfg.setUpdatedAt(OffsetDateTime.now());
        configRepository.save(cfg);
        return configView();
    }

    public Map<String, Object> testConnection(Map<String, Object> body, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        AiProviderConfig saved = requireConfig();
        boolean urlGiven = body != null && body.containsKey("baseUrl");
        String baseUrl = urlGiven
                ? str(body.get("baseUrl"))
                : firstNonBlank(saved.getBaseUrl(), envBaseUrl);
        String model = firstNonBlank(str(body == null ? null : body.get("model")), saved.getModel(), envModel);
        String authType = normalizeAuth(firstNonBlank(
                str(body == null ? null : body.get("authType")), saved.getAuthType(), envAuthType));
        boolean keyGiven = body != null && body.containsKey("apiKey");
        String apiKey = keyGiven ? str(body.get("apiKey")) : null;
        if (!keyGiven || looksMasked(apiKey)) {
            apiKey = firstNonBlank(saved.getApiKey(), envApiKey);
        }
        Map<String, String> headers;
        try {
            if (body != null && body.containsKey("extraHeaders")) {
                headers = LlmClient.parseExtraHeaders(body.get("extraHeaders"), objectMapper);
            } else {
                headers = LlmClient.parseExtraHeaders(saved.getExtraHeaders(), objectMapper);
            }
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
        if (isBlank(baseUrl) || isBlank(model) || isBlank(apiKey)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写接口地址、模型和 API Key 后再测连通");
        }
        LlmClient.Endpoint ep = new LlmClient.Endpoint(baseUrl, apiKey, model, authType, headers);
        long t0 = System.currentTimeMillis();
        LlmClient.ChatOutcome outcome = llmClient.ping(ep);
        long ms = System.currentTimeMillis() - t0;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", outcome.ok());
        m.put("endpoint", outcome.endpoint());
        m.put("httpStatus", outcome.httpStatus());
        m.put("latencyMs", ms);
        m.put("model", model);
        m.put("authType", authType);
        if (outcome.ok()) {
            m.put("message", "已连通，模型有响应");
        } else {
            m.put("message", outcome.error());
        }
        return m;
    }

    public Map<String, Object> latestInterpret(Long vulnId, SysUser user) {
        vulnManagementService.requireVisible(vulnId, user);
        return suggestionRepository
                .findFirstByFeatureAndTargetTypeAndTargetIdOrderByCreatedAtDesc(
                        AiSuggestion.FEATURE_INTERPRET, "VULN", vulnId)
                .map(this::toView)
                .orElse(null);
    }

    @Transactional
    public Map<String, Object> interpret(Long vulnId, SysUser user) {
        Vulnerability vuln = vulnManagementService.requireVisible(vulnId, user);
        LlmClient.Endpoint ep = requireReadyLlm();
        AiPromptService.Rendered prompt = aiPromptService.renderInterpret(vuln);
        LlmClient.ChatOutcome outcome = llmClient.chatJson(ep, prompt.system(), prompt.user());
        if (!outcome.ok()) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "大模型调用失败：" + outcome.error());
        }
        Map<String, Object> result = sanitizeInterpret(outcome.json());
        AiSuggestion saved = saveSuggestion(
                AiSuggestion.FEATURE_INTERPRET, "VULN", vulnId, null, ep.model(), result, user);
        return toView(saved);
    }

    @Transactional
    public Map<String, Object> acceptInterpret(Long suggestionId, Map<String, Object> body, SysUser user) {
        AiSuggestion s = suggestionRepository.findById(suggestionId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "建议不存在"));
        if (!AiSuggestion.FEATURE_INTERPRET.equals(s.getFeature()) || s.getTargetId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不是漏洞解读建议");
        }
        if (!AiSuggestion.STATUS_PENDING.equals(s.getStatus())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "该建议已处理");
        }
        Map<String, Object> result = s.getResultJson() == null ? Map.of() : s.getResultJson();
        boolean applyDesc = asBoolean(body == null ? null : body.get("applyDescription"));
        boolean applyImpact = asBoolean(body == null ? null : body.get("applyImpact"));
        boolean applyRem = body == null || body.get("applyRemediation") == null
                || asBoolean(body.get("applyRemediation"));
        if (!applyDesc && !applyImpact && !applyRem) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请至少选择一项写入字段");
        }
        String description = applyDesc ? str(result.get("summary")) : null;
        String impact = applyImpact ? str(result.get("risk")) : null;
        String remediation = applyRem
                ? firstNonBlank(str(result.get("remediationDraft")), str(result.get("howToFix")))
                : null;
        List<String> fields = new ArrayList<>();
        if (applyDesc) {
            fields.add("description");
        }
        if (applyImpact) {
            fields.add("impact");
        }
        if (applyRem) {
            fields.add("remediation");
        }
        Vulnerability updated = vulnManagementService.applyAiTextFields(
                s.getTargetId(), description, impact, remediation, user);
        s.setStatus(AiSuggestion.STATUS_ACCEPTED);
        s.setAcceptedFields(String.join(",", fields));
        s.setResolvedAt(OffsetDateTime.now());
        s.setResolvedBy(user.getId());
        suggestionRepository.save(s);
        Map<String, Object> view = toView(s);
        view.put("targetId", updated.getId());
        return view;
    }

    @Transactional
    public Map<String, Object> extractNotice(MultipartFile file, String pastedText, SysUser user) {
        menuPermissionService.requireAny(user, "vuln.regulatory.manage");
        String filename = file != null && !file.isEmpty() ? file.getOriginalFilename() : "pasted.txt";
        String text = nz(pastedText);
        if (file != null && !file.isEmpty()) {
            try {
                text = DocumentTextExtractor.extract(filename, file.getBytes());
            } catch (ResponseStatusException e) {
                throw e;
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "读取上传文件失败");
            }
            if (!isBlank(pastedText)) {
                text = text + "\n" + pastedText.trim();
                text = DocumentTextExtractor.clip(text);
            }
        }
        if (isBlank(text)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请上传通报文件或粘贴正文");
        }
        LlmClient.Endpoint ep = requireReadyLlm();
        AiPromptService.Rendered prompt = aiPromptService.renderExtract(text);
        LlmClient.ChatOutcome outcome = llmClient.chatJson(ep, prompt.system(), prompt.user(), 4096);
        if (!outcome.ok()) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "大模型调用失败：" + outcome.error());
        }
        Map<String, Object> result = sanitizeExtractNotice(outcome.json());
        AiSuggestion saved = saveSuggestion(
                AiSuggestion.FEATURE_EXTRACT_NOTICE, "REGULATORY", null, filename, ep.model(), result, user);
        return toView(saved);
    }

    private AiSuggestion saveSuggestion(
            String feature,
            String targetType,
            Long targetId,
            String sourceName,
            String model,
            Map<String, Object> result,
            SysUser user) {
        AiSuggestion s = new AiSuggestion();
        s.setFeature(feature);
        s.setStatus(AiSuggestion.STATUS_PENDING);
        s.setTargetType(targetType);
        s.setTargetId(targetId);
        s.setSourceName(sourceName);
        s.setModel(model);
        s.setFallback(false);
        s.setResultJson(result);
        s.setCreatedBy(user == null ? null : user.getId());
        s.setCreatedAt(OffsetDateTime.now());
        return suggestionRepository.save(s);
    }

    public Map<String, Object> toView(AiSuggestion s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId());
        m.put("feature", s.getFeature());
        m.put("status", s.getStatus());
        m.put("targetType", s.getTargetType());
        m.put("targetId", s.getTargetId());
        m.put("sourceName", s.getSourceName());
        m.put("model", s.getModel());
        m.put("fallback", s.isFallback());
        m.put("result", s.getResultJson());
        m.put("acceptedFields", s.getAcceptedFields());
        m.put("createdAt", s.getCreatedAt());
        m.put("resolvedAt", s.getResolvedAt());
        return m;
    }

    private Map<String, Object> sanitizeInterpret(JsonNode node) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("summary", text(node, "summary"));
        out.put("risk", text(node, "risk"));
        out.put("howToFix", text(node, "howToFix"));
        out.put("falsePositiveHint", text(node, "falsePositiveHint"));
        out.put("remediationDraft", firstNonBlank(text(node, "remediationDraft"), text(node, "howToFix")));
        return out;
    }

    private Map<String, Object> sanitizeExtractNotice(JsonNode node) {
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Object> shared = sanitizeExtractItem(node, Map.of());
        if (node != null && node.has("items") && node.get("items").isArray()) {
            for (JsonNode it : node.get("items")) {
                if (it != null && it.isObject()) {
                    items.add(sanitizeExtractItem(it, shared));
                }
            }
        }
        if (items.isEmpty()) {
            boolean looksItem = node != null && (node.hasNonNull("title") || node.hasNonNull("cveId")
                    || node.hasNonNull("cnvdId") || node.hasNonNull("affectedComponent"));
            if (looksItem) {
                items.add(shared);
            }
        }
        items = dedupeExtractItems(items);
        fillExtractRegNos(items);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("docNo", shared.get("docNo"));
        out.put("noticeName", shared.get("noticeName"));
        out.put("issuedAt", shared.get("issuedAt"));
        out.put("agency", shared.get("agency"));
        out.put("sourceType", shared.get("sourceType"));
        out.put("applyYear", shared.get("applyYear"));
        out.put("batchLabel", shared.get("batchLabel"));
        out.put("investigateScope", shared.get("investigateScope"));
        out.put("items", items);
        out.put("itemCount", items.size());
        out.put("confidenceNote", "已提取 " + items.size() + " 条，请逐条核对后再入库，不会自动创建台账。");
        return out;
    }

    private Map<String, Object> sanitizeExtractItem(JsonNode node, Map<String, Object> shared) {
        Map<String, Object> raw = sanitizeExtract(node);
        if (shared != null && !shared.isEmpty()) {
            for (String key : List.of("agency", "sourceType", "docNo", "noticeName", "issuedAt",
                    "batchLabel", "investigateScope")) {
                fillIfBlank(raw, shared, key);
            }
            if (raw.get("applyYear") == null && shared.get("applyYear") != null) {
                raw.put("applyYear", shared.get("applyYear"));
            }
        }
        applyExtractDefaults(raw);
        return raw;
    }

    private static void applyExtractDefaults(Map<String, Object> raw) {
        if (strVal(raw.get("agency")).isBlank()) {
            raw.put("agency", "OTHER");
        }
        if (strVal(raw.get("sourceType")).isBlank()) {
            raw.put("sourceType", "NOTICE");
        }
        if (strVal(raw.get("noticeName")).isBlank()) {
            raw.put("noticeName", strVal(raw.get("title")));
        }
    }

    private static void fillIfBlank(Map<String, Object> raw, Map<String, Object> shared, String key) {
        Object cur = raw.get(key);
        Object fallback = shared.get(key);
        if ((cur == null || String.valueOf(cur).isBlank()) && fallback != null && !String.valueOf(fallback).isBlank()) {
            raw.put(key, fallback);
        }
    }

    private static List<Map<String, Object>> dedupeExtractItems(List<Map<String, Object>> items) {
        List<Map<String, Object>> out = new ArrayList<>();
        java.util.Set<String> seen = new java.util.LinkedHashSet<>();
        for (Map<String, Object> it : items) {
            String cve = strVal(it.get("cveId")).toUpperCase();
            String cnvd = strVal(it.get("cnvdId")).toUpperCase();
            String title = strVal(it.get("title"));
            String key = !cve.isBlank() ? "CVE:" + cve
                    : !cnvd.isBlank() ? "CNVD:" + cnvd
                    : !title.isBlank() ? "T:" + title
                    : null;
            if (key != null && !seen.add(key)) {
                continue;
            }
            if (title.isBlank() && cve.isBlank() && cnvd.isBlank() && strVal(it.get("affectedComponent")).isBlank()) {
                continue;
            }
            if (out.size() >= 40) {
                break;
            }
            out.add(it);
        }
        return out;
    }

    private static void fillExtractRegNos(List<Map<String, Object>> items) {
        java.util.Set<String> used = new java.util.LinkedHashSet<>();
        int i = 1;
        for (Map<String, Object> it : items) {
            String reg = strVal(it.get("regNo"));
            if (reg.isBlank()) {
                String cve = strVal(it.get("cveId"));
                String cnvd = strVal(it.get("cnvdId"));
                String vendor = strVal(it.get("vendorVulnId"));
                reg = !cve.isBlank() ? cve : !cnvd.isBlank() ? cnvd : !vendor.isBlank() ? vendor : ("REG-EXT-" + i);
            }
            String base = reg;
            int n = 2;
            while (!used.add(reg.toUpperCase())) {
                reg = base + "-" + n;
                n++;
            }
            it.put("regNo", reg);
            i++;
        }
    }

    private static String strVal(Object v) {
        return v == null ? "" : String.valueOf(v).trim();
    }

    private Map<String, Object> sanitizeExtract(JsonNode node) {
        String agency = RegulatoryCatalog.resolveAgency(text(node, "agency"));
        String sourceType = RegulatoryCatalog.resolveSourceType(text(node, "sourceType"));
        String severity = RegulatoryCatalog.resolveSeverity(text(node, "severity"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("regNo", text(node, "regNo"));
        out.put("title", text(node, "title"));
        out.put("agency", agency == null ? "" : agency);
        out.put("sourceType", sourceType == null ? "" : sourceType);
        out.put("docNo", text(node, "docNo"));
        out.put("noticeName", text(node, "noticeName"));
        out.put("issuedAt", text(node, "issuedAt"));
        out.put("cveId", text(node, "cveId").toUpperCase());
        out.put("cnvdId", text(node, "cnvdId").toUpperCase());
        out.put("cnnvdId", text(node, "cnnvdId").toUpperCase());
        out.put("vendorVulnId", text(node, "vendorVulnId"));
        out.put("severity", severity == null ? "" : severity);
        out.put("vulnType", text(node, "vulnType"));
        out.put("affectedComponent", text(node, "affectedComponent"));
        out.put("affectedVersionRange", text(node, "affectedVersionRange"));
        out.put("investigateDeadline", text(node, "investigateDeadline"));
        out.put("fixDeadline", text(node, "fixDeadline"));
        Object year = null;
        if (node != null && node.hasNonNull("applyYear")) {
            JsonNode y = node.get("applyYear");
            if (y.isNumber()) {
                year = y.asInt();
            } else {
                try {
                    year = Integer.parseInt(y.asText().trim());
                } catch (NumberFormatException ignored) {
                    year = null;
                }
            }
        }
        out.put("applyYear", year);
        out.put("batchLabel", text(node, "batchLabel"));
        out.put("investigateScope", text(node, "investigateScope"));
        out.put("remediationReq", text(node, "remediationReq"));
        out.put("referenceUrl", text(node, "referenceUrl"));
        out.put("confidenceNote", "请核对提取结果后再创建台账，不会自动入库。");
        return out;
    }

    private LlmClient.Endpoint requireReadyLlm() {
        AiProviderConfig cfg = requireConfig();
        if (!cfg.isEnabled()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "大模型功能未启用");
        }
        LlmClient.Endpoint ep = resolveLlm(cfg).endpoint();
        if (!ep.ready()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "请先在「大模型配置」中填写接口地址、模型和 API Key");
        }
        return ep;
    }

    private ResolvedLlm resolveLlm(AiProviderConfig cfg) {
        Map<String, String> headers = LlmClient.parseExtraHeaders(cfg.getExtraHeaders(), objectMapper);
        if (cfg.isEnabled() && !isBlank(cfg.getBaseUrl()) && !isBlank(cfg.getApiKey())) {
            return new ResolvedLlm(new LlmClient.Endpoint(
                    cfg.getBaseUrl(),
                    cfg.getApiKey(),
                    firstNonBlank(cfg.getModel(), envModel, "gpt-4o-mini"),
                    normalizeAuth(firstNonBlank(cfg.getAuthType(), envAuthType)),
                    headers), false);
        }
        if (envEnabled && !isBlank(envBaseUrl) && !isBlank(envApiKey)) {
            return new ResolvedLlm(new LlmClient.Endpoint(
                    envBaseUrl,
                    envApiKey,
                    firstNonBlank(envModel, "gpt-4o-mini"),
                    normalizeAuth(envAuthType),
                    Map.of()), true);
        }
        return new ResolvedLlm(new LlmClient.Endpoint(
                "", "", firstNonBlank(cfg.getModel(), envModel, "gpt-4o-mini"),
                normalizeAuth(firstNonBlank(cfg.getAuthType(), envAuthType)), Map.of()), false);
    }

    private AiProviderConfig requireConfig() {
        return configRepository.findById(CONFIG_ID).orElseGet(() -> {
            AiProviderConfig cfg = new AiProviderConfig();
            cfg.setId(CONFIG_ID);
            cfg.setEnabled(false);
            cfg.setBaseUrl("");
            cfg.setApiKey("");
            cfg.setModel(firstNonBlank(envModel, "gpt-4o-mini"));
            cfg.setAuthType(normalizeAuth(envAuthType));
            cfg.setExtraHeaders("{}");
            OffsetDateTime now = OffsetDateTime.now();
            cfg.setCreatedAt(now);
            cfg.setUpdatedAt(now);
            return configRepository.save(cfg);
        });
    }

    private record ResolvedLlm(LlmClient.Endpoint endpoint, boolean fromEnv) {
    }

    private static String text(JsonNode node, String key) {
        if (node == null || !node.has(key) || node.get(key).isNull()) {
            return "";
        }
        return node.get(key).asText("").trim();
    }

    private static String normalizeAuth(String raw) {
        String t = raw == null ? "" : raw.trim().toUpperCase();
        if ("API_KEY".equals(t) || "APIKEY".equals(t) || "AZURE".equals(t)) {
            return LlmClient.AUTH_API_KEY;
        }
        return LlmClient.AUTH_BEARER;
    }

    private String prettyExtra(String raw) {
        try {
            Map<String, String> headers = LlmClient.parseExtraHeaders(raw, objectMapper);
            if (headers.isEmpty()) {
                return "";
            }
            return objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(headers);
        } catch (Exception e) {
            return raw == null ? "" : raw;
        }
    }

    private static String maskKey(String key) {
        if (isBlank(key)) {
            return "";
        }
        String t = key.trim();
        if (t.length() <= 8) {
            return "********";
        }
        return t.substring(0, 3) + "********" + t.substring(t.length() - 2);
    }

    private static boolean looksMasked(String key) {
        return key != null && key.contains("********");
    }

    private static boolean asBoolean(Object v) {
        if (v instanceof Boolean b) {
            return b;
        }
        if (v == null) {
            return false;
        }
        return "true".equalsIgnoreCase(String.valueOf(v).trim()) || "1".equals(String.valueOf(v).trim());
    }

    private static String str(Object v) {
        return v == null ? "" : String.valueOf(v).trim();
    }

    private static String nz(String s) {
        return s == null ? "" : s.trim();
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) {
            return "";
        }
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return "";
    }

}
