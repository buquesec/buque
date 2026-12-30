package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.WorkflowService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system/workflow-binding-rules")
@RequiredArgsConstructor
public class WorkflowBindingRuleController {

    private final WorkflowService workflowService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;

    @GetMapping
    public List<Map<String, Object>> list() {
        return workflowService.listBindingRules();
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody BindingRuleBody body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        Map<String, Object> saved = workflowService.createBindingRule(
                body.getName(), body.getToolTypeCode(), body.getOrgUnitId(),
                body.getWorkflowId(), body.getPriority(), body.getEnabled());
        opLogService.info(OpLogService.CAT_SYSTEM, "WF_RULE_CREATE", "新建流程绑定规则",
                "name=" + body.getName(), op, request);
        return saved;
    }

    @PutMapping("/{ruleId}")
    public Map<String, Object> update(@PathVariable Long ruleId, @RequestBody BindingRuleBody body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        Map<String, Object> saved = workflowService.updateBindingRule(
                ruleId, body.getName(), body.getToolTypeCode(), body.getOrgUnitId(),
                body.getWorkflowId(), body.getPriority(), body.getEnabled());
        opLogService.info(OpLogService.CAT_SYSTEM, "WF_RULE_UPDATE", "更新流程绑定规则",
                "id=" + ruleId, op, request);
        return saved;
    }

    @DeleteMapping("/{ruleId}")
    public Map<String, Object> delete(@PathVariable Long ruleId, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        workflowService.deleteBindingRule(ruleId);
        opLogService.warn(OpLogService.CAT_SYSTEM, "WF_RULE_DELETE", "删除流程绑定规则",
                "id=" + ruleId, op, request);
        return Map.of("ok", true);
    }

    @Getter
    @Setter
    public static class BindingRuleBody {
        private String name;
        private String toolTypeCode;
        private Long orgUnitId;
        private Long workflowId;
        private Integer priority;
        private Boolean enabled;
    }
}
