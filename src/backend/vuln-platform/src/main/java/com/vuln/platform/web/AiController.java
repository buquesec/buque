package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.ai.AiCopilotService;
import com.vuln.platform.service.ai.AiPromptService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/ai")
@RequiredArgsConstructor
public class AiController {

    private final AiCopilotService aiCopilotService;
    private final AiPromptService aiPromptService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;
    private final MenuPermissionService menuPermissionService;

    @GetMapping("/status")
    public Map<String, Object> status(HttpServletRequest request) {
        currentUserResolver.resolve(request);
        return aiCopilotService.featureStatus();
    }

    @GetMapping("/config")
    public Map<String, Object> getConfig(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "system.ai-config", "system.config");
        return aiCopilotService.configView();
    }

    @PutMapping("/config")
    public Map<String, Object> updateConfig(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = aiCopilotService.updateConfig(body, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_AI_CONFIG", "更新 AI 助手配置",
                "enabled=" + saved.get("enabled") + ", model=" + saved.get("model") + ", ready=" + saved.get("ready"),
                user, request);
        return saved;
    }

    @PostMapping("/config/test")
    public Map<String, Object> testConfig(@RequestBody(required = false) Map<String, Object> body,
                                          HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> result = aiCopilotService.testConnection(body == null ? Map.of() : body, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "TEST_AI_CONFIG", "测试 AI 网关连通",
                "ok=" + result.get("ok") + ", endpoint=" + result.get("endpoint") + ", model=" + result.get("model"),
                user, request);
        return result;
    }

    @GetMapping("/prompts")
    public Map<String, Object> listPrompts(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "system.ai-config", "system.config");
        return aiPromptService.catalog();
    }

    @PostMapping("/prompts")
    public Map<String, Object> createPrompt(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = aiPromptService.create(body == null ? Map.of() : body, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "CREATE_AI_PROMPT", "新增 AI 提示词条目",
                "purpose=" + (body == null ? null : body.get("purposeCode"))
                        + ", sourceTypeId=" + (body == null ? null : body.get("sourceTypeId")),
                user, request);
        return saved;
    }

    @PutMapping("/prompts/{code}")
    public Map<String, Object> updatePrompt(@PathVariable String code,
                                            @RequestParam(required = false) Long sourceTypeId,
                                            @RequestBody Map<String, Object> body,
                                            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = aiPromptService.update(code, body == null ? Map.of() : body, sourceTypeId, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_AI_PROMPT", "更新 AI 提示词",
                "code=" + code + ", sourceTypeId=" + sourceTypeId, user, request);
        return saved;
    }

    @PostMapping("/prompts/{code}/reset")
    public Map<String, Object> resetPrompt(@PathVariable String code,
                                           @RequestParam(required = false) Long sourceTypeId,
                                           HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = aiPromptService.reset(code, sourceTypeId, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "RESET_AI_PROMPT", "恢复 AI 提示词默认",
                "code=" + code + ", sourceTypeId=" + sourceTypeId, user, request);
        return saved;
    }

    @DeleteMapping("/prompts/{code}")
    public Map<String, Object> deletePrompt(@PathVariable String code,
                                            @RequestParam Long sourceTypeId,
                                            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> saved = aiPromptService.delete(code, sourceTypeId, user);
        opLogService.info(OpLogService.CAT_SYSTEM, "DELETE_AI_PROMPT", "删除 AI 提示词条目",
                "code=" + code + ", sourceTypeId=" + sourceTypeId, user, request);
        return saved;
    }

    @GetMapping("/vulnerabilities/{id}/interpret")
    public Map<String, Object> latestInterpret(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> latest = aiCopilotService.latestInterpret(id, user);
        return latest == null ? Map.of() : latest;
    }

    @PostMapping("/vulnerabilities/{id}/interpret")
    public Map<String, Object> interpret(@PathVariable Long id, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> view = aiCopilotService.interpret(id, user);
        opLogService.info(OpLogService.CAT_VULN, "AI_INTERPRET", "生成漏洞AI解读",
                "vulnId=" + id + ", suggestionId=" + view.get("id") + ", fallback=" + view.get("fallback"),
                user, request);
        return view;
    }

    @PostMapping("/suggestions/{id}/accept")
    public Map<String, Object> accept(@PathVariable Long id, @RequestBody(required = false) Map<String, Object> body,
                                      HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> view = aiCopilotService.acceptInterpret(id, body == null ? Map.of() : body, user);
        opLogService.info(OpLogService.CAT_VULN, "AI_ACCEPT_INTERPRET", "采纳漏洞解读",
                "vulnId=" + view.get("targetId") + ", suggestionId=" + id + ", fields=" + view.get("acceptedFields"),
                user, request);
        return view;
    }

    @PostMapping(value = "/regulatory/extract", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> extractNotice(
            @RequestPart(value = "file", required = false) MultipartFile file,
            @RequestParam(value = "text", required = false) String text,
            HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        Map<String, Object> view = aiCopilotService.extractNotice(file, text, user);
        opLogService.info(OpLogService.CAT_VULN, "AI_EXTRACT_NOTICE", "提取监管通报草稿",
                "suggestionId=" + view.get("id") + ", source=" + view.get("sourceName")
                        + ", fallback=" + view.get("fallback"),
                user, request);
        return view;
    }
}
