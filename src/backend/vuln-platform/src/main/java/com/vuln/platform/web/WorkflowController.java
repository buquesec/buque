package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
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
@RequestMapping("/api/v1/system/workflows")
@RequiredArgsConstructor
public class WorkflowController {

    private final WorkflowService workflowService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;
    private final MenuPermissionService menuPermissionService;

    @GetMapping
    public List<Map<String, Object>> list() {
        return workflowService.listWorkflows();
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable Long id) {
        return workflowService.getWorkflow(id);
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody WorkflowUpsertBody body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.create");
        Map<String, Object> saved = workflowService.createWorkflow(
                body.getCode(), body.getName(), body.getDescription(),
                body.getEnabled(), body.getIsDefault(), body.getAllowTransitionAttachment());
        opLogService.warn(OpLogService.CAT_SYSTEM, "WF_CREATE", "新建处置流程",
                "code=" + body.getCode(), op, request);
        return saved;
    }

    @PutMapping("/{id}")
    public Map<String, Object> update(@PathVariable Long id, @RequestBody WorkflowUpsertBody body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.edit");
        Map<String, Object> saved = workflowService.updateWorkflow(
                id, body.getName(), body.getDescription(),
                body.getEnabled(), body.getIsDefault(), body.getAllowTransitionAttachment());
        opLogService.info(OpLogService.CAT_SYSTEM, "WF_UPDATE", "更新处置流程",
                "id=" + id, op, request);
        return saved;
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.delete");
        workflowService.deleteWorkflow(id);
        opLogService.warn(OpLogService.CAT_SYSTEM, "WF_DELETE", "删除处置流程",
                "id=" + id, op, request);
        return Map.of("ok", true);
    }

    @GetMapping("/{id}/versions")
    public List<Map<String, Object>> versions(@PathVariable Long id) {
        return workflowService.listVersions(id);
    }

    @GetMapping("/{id}/versions/{versionId}")
    public Map<String, Object> version(@PathVariable Long id, @PathVariable Long versionId) {
        return workflowService.getVersion(id, versionId);
    }

    @GetMapping("/{id}/draft")
    public Map<String, Object> draft(@PathVariable Long id) {
        return workflowService.getDraft(id);
    }

    @PutMapping("/{id}/draft")
    public Map<String, Object> saveDraft(@PathVariable Long id, @RequestBody DraftBody body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.edit");
        Map<String, Object> saved = workflowService.saveDraft(id, body.getSnapshot());
        opLogService.info(OpLogService.CAT_SYSTEM, "WF_DRAFT_SAVE", "保存流程草稿",
                "workflowId=" + id, op, request);
        return saved;
    }

    @PostMapping("/{id}/versions/{versionId}/publish")
    public Map<String, Object> publish(@PathVariable Long id, @PathVariable Long versionId, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.publish");
        Map<String, Object> saved = workflowService.publish(id, versionId);
        opLogService.warn(OpLogService.CAT_SYSTEM, "WF_PUBLISH", "发布流程版本",
                "workflowId=" + id + ", versionId=" + versionId, op, request);
        return saved;
    }

    @PostMapping("/{id}/versions/{versionId}/fork-draft")
    public Map<String, Object> forkDraft(@PathVariable Long id, @PathVariable Long versionId, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.workflows.edit");
        Map<String, Object> saved = workflowService.forkDraft(id, versionId);
        opLogService.info(OpLogService.CAT_SYSTEM, "WF_FORK_DRAFT", "基于版本新建草稿",
                "workflowId=" + id + ", fromVersionId=" + versionId, op, request);
        return saved;
    }

    @Getter
    @Setter
    public static class WorkflowUpsertBody {
        private String code;
        private String name;
        private String description;
        private Boolean enabled;
        private Boolean isDefault;
        private Boolean allowTransitionAttachment;
    }

    @Getter
    @Setter
    public static class DraftBody {
        private Object snapshot;
    }
}
