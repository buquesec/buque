package com.vuln.platform.service.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiHeuristicsTest {

    @Test
    void completionsUrlNormalizesBase() {
        assertEquals("https://api.openai.com/v1/chat/completions",
                LlmClient.completionsUrl("https://api.openai.com/v1/"));
        assertEquals("https://api.deepseek.com/v1/chat/completions",
                LlmClient.completionsUrl("https://api.deepseek.com"));
        assertEquals("http://127.0.0.1:11434/v1/chat/completions",
                LlmClient.completionsUrl("http://127.0.0.1:11434/v1/chat/completions"));
        assertEquals("https://open.bigmodel.cn/api/paas/v4/chat/completions",
                LlmClient.completionsUrl("https://open.bigmodel.cn/api/paas/v4"));
        assertEquals("https://gw.example.com/llm/chat/completions",
                LlmClient.completionsUrl("https://gw.example.com/llm"));
        assertEquals(
                "https://res.openai.azure.com/openai/deployments/gpt4/chat/completions?api-version=2024-02-15-preview",
                LlmClient.completionsUrl(
                        "https://res.openai.azure.com/openai/deployments/gpt4/chat/completions?api-version=2024-02-15-preview"));
    }

    @Test
    void parseJsonObjectAcceptsBrokenQwenOutput() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode quotedNewlines = LlmClient.parseJsonObject("""
                {
                  "summary": "第一段
                第二段",
                  "risk": "业务可能被冒用"
                }
                """, mapper);
        assertEquals("第一段\n第二段", quotedNewlines.path("summary").asText());

        JsonNode unquoted = LlmClient.parseJsonObject("""
                "summary":这是一个关于电子邮件接收点配置不安全的漏洞提示。
                从现有材料看不出具体入口。
                "risk": 中等风险，邮箱可能被冒用。
                "howToFix":运维收紧接收点权限。
                "falsePositiveHint":建议核对是否仍对外开放。
                "remediationDraft":1. 核对配置
                """, mapper);
        assertTrue(unquoted.path("summary").asText().contains("电子邮件"));
        assertTrue(unquoted.path("risk").asText().contains("冒用"));
        assertEquals("运维收紧接收点权限。", unquoted.path("howToFix").asText());
    }

    @Test
    void interpretPromptTargetsNonExpertManagers() {
        var p = AiPromptCatalog.require(AiPromptCatalog.INTERPRET);
        String system = p.defaultSystem();
        assertTrue(system.contains("summary"));
        assertTrue(system.contains("risk"));
        assertTrue(system.contains("howToFix"));
        assertTrue(system.contains("falsePositiveHint"));
        assertTrue(system.contains("remediationDraft"));
        assertTrue(system.contains("安全管理人员"));
        assertTrue(system.contains("攻击过程"));
        assertTrue(system.contains("不要断言就是误报"));
        assertTrue(p.defaultUser().contains("{{title}}"));
        assertTrue(p.defaultUser().contains("不要编造"));
    }

    @Test
    void interpretPlaceholdersDifferBySourceType() {
        var sca = AiPromptCatalog.placeholdersFor(AiPromptCatalog.INTERPRET, "SCA", List.of());
        assertTrue(sca.stream().anyMatch(p -> "componentName".equals(p.key())));
        assertTrue(sca.stream().anyMatch(p -> "fixedVersion".equals(p.key())));
        var dast = AiPromptCatalog.placeholdersFor(AiPromptCatalog.INTERPRET, "DAST", List.of());
        assertTrue(dast.stream().anyMatch(p -> "protocol".equals(p.key())));
        assertTrue(AiPromptCatalog.recommendedUser(AiPromptCatalog.INTERPRET, "SCA").contains("{{componentName}}"));
        assertTrue(AiPromptCatalog.recommendedSystem(AiPromptCatalog.INTERPRET, "SAST").contains("静态代码扫描"));
    }

    @Test
    void extractPromptAsksForAllItems() {
        var p = AiPromptCatalog.require(AiPromptCatalog.EXTRACT_NOTICE);
        assertTrue(p.defaultSystem().contains("items"));
        assertTrue(p.defaultSystem().contains("有几条漏洞就提取几条"));
        assertTrue(p.defaultUser().contains("全部漏洞条目"));
        assertTrue(p.defaultUser().contains("{{text}}"));
    }

    @Test
    void parseJsonObjectWrapsArrayAsItems() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode node = LlmClient.parseJsonObject("""
                [{"title":"A","cveId":"CVE-2021-44228"},{"title":"B","cveId":"CVE-2022-22965"}]
                """, mapper);
        assertTrue(node.has("items"));
        assertEquals(2, node.get("items").size());
        assertEquals("A", node.get("items").get(0).path("title").asText());
    }

    @Test
    void renderReplacesPlaceholders() {
        Map<String, String> vars = Map.of("title", "硬编码口令", "text", "正文CVE-1");
        assertEquals("漏洞：硬编码口令", AiPromptCatalog.render("漏洞：{{title}}", vars));
        assertTrue(AiPromptCatalog.render(AiPromptCatalog.require(AiPromptCatalog.EXTRACT_NOTICE).defaultUser(), vars)
                .contains("正文CVE-1"));
        assertEquals("空", AiPromptCatalog.render("{{missing}}空", Map.of()));
    }

    @Test
    void decodeUtf8Text() {
        String s = DocumentTextExtractor.decodeText("监管通报 CVE-2024-1".getBytes(StandardCharsets.UTF_8));
        assertTrue(s.contains("监管通报"));
    }
}
