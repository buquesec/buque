package com.vuln.platform.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.OrgUnit;
import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.domain.Workflow;
import com.vuln.platform.domain.WorkflowBindingRule;
import com.vuln.platform.domain.WorkflowVersion;
import com.vuln.platform.repository.OrgUnitRepository;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.WorkOrderRepository;
import com.vuln.platform.repository.WorkflowBindingRuleRepository;
import com.vuln.platform.repository.WorkflowRepository;
import com.vuln.platform.repository.WorkflowVersionRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.*;

@Service
@RequiredArgsConstructor
public class WorkflowService {

    public static final String STATUS_DRAFT = "DRAFT";
    public static final String STATUS_PUBLISHED = "PUBLISHED";
    public static final String STATUS_ARCHIVED = "ARCHIVED";

    private static final String EMPTY_SNAPSHOT = "{\"stages\":[],\"transitions\":[]}";

    private final WorkflowRepository workflowRepository;
    private final WorkflowVersionRepository workflowVersionRepository;
    private final WorkflowBindingRuleRepository bindingRuleRepository;
    private final WorkOrderRepository workOrderRepository;
    private final OrgUnitRepository orgUnitRepository;
    private final SourceTypeRepository sourceTypeRepository;
    private final ObjectMapper objectMapper;

    public record MatchedWorkflow(
            Workflow workflow,
            WorkflowVersion published,
            WorkflowBindingRule rule,
            String source
    ) {}

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listWorkflows() {
        List<Workflow> list = workflowRepository.findAll();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Workflow w : list) {
            out.add(toWorkflowSummary(w));
        }
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getWorkflow(Long id) {
        return toWorkflowSummary(requireWorkflow(id));
    }

    @Transactional
    public Map<String, Object> createWorkflow(String code, String name, String description,
                                              Boolean enabled, Boolean isDefault,
                                              Boolean allowTransitionAttachment) {
        requireText(code, "code");
        requireText(name, "name");
        if (workflowRepository.findByCode(code.trim()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "流程编码已存在");
        }
        OffsetDateTime now = OffsetDateTime.now();
        Workflow w = new Workflow();
        w.setCode(code.trim());
        w.setName(name.trim());
        w.setDescription(blankToNull(description));
        w.setEnabled(enabled == null || enabled);
        w.setAllowTransitionAttachment(allowTransitionAttachment == null || allowTransitionAttachment);
        boolean makeDefault = Boolean.TRUE.equals(isDefault) || workflowRepository.count() == 0;
        if (makeDefault) {
            workflowRepository.clearAllDefaults();
            w.setIsDefault(true);
        } else {
            w.setIsDefault(false);
        }
        w.setCreatedAt(now);
        w.setUpdatedAt(now);
        Workflow saved = workflowRepository.save(w);

        WorkflowVersion draft = new WorkflowVersion();
        draft.setWorkflowId(saved.getId());
        draft.setVersionNo(1);
        draft.setStatus(STATUS_DRAFT);
        draft.setSnapshotJson(defaultDraftSnapshot());
        draft.setCreatedAt(now);
        draft.setUpdatedAt(now);
        workflowVersionRepository.save(draft);
        return toWorkflowSummary(saved);
    }

    @Transactional
    public Map<String, Object> updateWorkflow(Long id, String name, String description,
                                              Boolean enabled, Boolean isDefault,
                                              Boolean allowTransitionAttachment) {
        Workflow w = requireWorkflow(id);
        if (name != null && !name.isBlank()) {
            w.setName(name.trim());
        }
        if (description != null) {
            w.setDescription(blankToNull(description));
        }
        if (enabled != null) {
            w.setEnabled(enabled);
        }
        if (allowTransitionAttachment != null) {
            w.setAllowTransitionAttachment(allowTransitionAttachment);
        }
        if (Boolean.TRUE.equals(isDefault)) {
            workflowRepository.clearDefaultExcept(id);
            w.setIsDefault(true);
        } else if (Boolean.FALSE.equals(isDefault)) {
            if (Boolean.TRUE.equals(w.getIsDefault())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请先指定其他默认流程后再取消当前默认");
            }
            w.setIsDefault(false);
        }
        w.setUpdatedAt(OffsetDateTime.now());
        return toWorkflowSummary(workflowRepository.save(w));
    }

    @Transactional
    public void deleteWorkflow(Long id) {
        Workflow w = requireWorkflow(id);
        if (workflowRepository.count() <= 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "至少保留一条流程");
        }
        if (Boolean.TRUE.equals(w.getIsDefault())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请先指定其他默认流程后再删除");
        }
        if (workOrderRepository.countReferencingWorkflow(id) > 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "有工单使用该流程，无法删除");
        }
        bindingRuleRepository.deleteByWorkflowId(id);
        workflowVersionRepository.deleteByWorkflowId(id);
        workflowRepository.delete(w);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listVersions(Long workflowId) {
        requireWorkflow(workflowId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (WorkflowVersion v : workflowVersionRepository.findByWorkflowIdOrderByVersionNoDesc(workflowId)) {
            out.add(toVersionView(v));
        }
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getVersion(Long workflowId, Long versionId) {
        requireWorkflow(workflowId);
        WorkflowVersion v = workflowVersionRepository.findByIdAndWorkflowId(versionId, workflowId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "版本不存在"));
        return toVersionDetail(v);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getDraft(Long workflowId) {
        requireWorkflow(workflowId);
        WorkflowVersion draft = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(workflowId, STATUS_DRAFT)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "当前无草稿版本"));
        return toVersionDetail(draft);
    }

    @Transactional
    public Map<String, Object> saveDraft(Long workflowId, Object snapshot) {
        requireWorkflow(workflowId);
        WorkflowVersion draft = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(workflowId, STATUS_DRAFT)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "当前无草稿版本，请先基于已发布版本新建草稿"));
        String json = writeSnapshot(snapshot);
        validateSnapshot(json, false);
        draft.setSnapshotJson(json);
        draft.setUpdatedAt(OffsetDateTime.now());
        return toVersionDetail(workflowVersionRepository.save(draft));
    }

    @Transactional
    public Map<String, Object> publish(Long workflowId, Long versionId) {
        requireWorkflow(workflowId);
        WorkflowVersion draft = workflowVersionRepository.findByIdAndWorkflowId(versionId, workflowId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "版本不存在"));
        if (!STATUS_DRAFT.equals(draft.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仅草稿版本可发布");
        }
        validateSnapshot(draft.getSnapshotJson(), true);
        OffsetDateTime now = OffsetDateTime.now();
        for (WorkflowVersion v : workflowVersionRepository.findByWorkflowIdOrderByVersionNoDesc(workflowId)) {
            if (STATUS_PUBLISHED.equals(v.getStatus())) {
                v.setStatus(STATUS_ARCHIVED);
                v.setUpdatedAt(now);
                workflowVersionRepository.save(v);
            }
        }
        draft.setStatus(STATUS_PUBLISHED);
        draft.setPublishedAt(now);
        draft.setUpdatedAt(now);
        workflowVersionRepository.save(draft);
        return toVersionDetail(draft);
    }

    @Transactional
    public Map<String, Object> forkDraft(Long workflowId, Long versionId) {
        requireWorkflow(workflowId);
        if (workflowVersionRepository.findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(workflowId, STATUS_DRAFT).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "已存在草稿，请先编辑或发布现有草稿");
        }
        WorkflowVersion source = workflowVersionRepository.findByIdAndWorkflowId(versionId, workflowId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "版本不存在"));
        if (!STATUS_PUBLISHED.equals(source.getStatus()) && !STATUS_ARCHIVED.equals(source.getStatus())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请基于已发布或已归档版本新建草稿");
        }
        int nextNo = workflowVersionRepository.findByWorkflowIdOrderByVersionNoDesc(workflowId).stream()
                .mapToInt(WorkflowVersion::getVersionNo)
                .max()
                .orElse(0) + 1;
        OffsetDateTime now = OffsetDateTime.now();
        WorkflowVersion draft = new WorkflowVersion();
        draft.setWorkflowId(workflowId);
        draft.setVersionNo(nextNo);
        draft.setStatus(STATUS_DRAFT);
        draft.setSnapshotJson(source.getSnapshotJson());
        draft.setCreatedAt(now);
        draft.setUpdatedAt(now);
        return toVersionDetail(workflowVersionRepository.save(draft));
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listBindingRules() {
        Map<Long, String> orgNames = new HashMap<>();
        for (OrgUnit o : orgUnitRepository.findAll()) {
            orgNames.put(o.getId(), o.getName());
        }
        Map<Long, String> wfNames = new HashMap<>();
        for (Workflow w : workflowRepository.findAll()) {
            wfNames.put(w.getId(), w.getName());
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (WorkflowBindingRule r : bindingRuleRepository.findAllByOrderByPriorityAscIdAsc()) {
            out.add(toRuleView(r, orgNames, wfNames));
        }
        return out;
    }

    /**
     * Match an enabled binding rule (tool type + dept), then fall back to the default workflow.
     * Specificity: tool type +50, department +30; tie-break by priority (lower first), then rule id.
     */
    @Transactional(readOnly = true)
    public MatchedWorkflow resolveForVulnerability(Vulnerability vuln) {
        String toolType = resolveToolTypeCode(vuln);
        Long orgId = vuln == null ? null : vuln.getOrgUnitId();

        Map<Long, Workflow> workflows = new HashMap<>();
        for (Workflow w : workflowRepository.findAll()) {
            workflows.put(w.getId(), w);
        }

        WorkflowBindingRule best = null;
        int bestScore = -1;
        int bestPriority = Integer.MAX_VALUE;
        long bestId = Long.MAX_VALUE;
        for (WorkflowBindingRule rule : bindingRuleRepository.findAllByOrderByPriorityAscIdAsc()) {
            if (!Boolean.TRUE.equals(rule.getEnabled())) {
                continue;
            }
            Workflow wf = workflows.get(rule.getWorkflowId());
            if (wf == null || !Boolean.TRUE.equals(wf.getEnabled())) {
                continue;
            }
            String ruleTool = blankToNull(rule.getToolTypeCode());
            if (ruleTool != null && (toolType == null || !ruleTool.equalsIgnoreCase(toolType))) {
                continue;
            }
            if (rule.getOrgUnitId() != null && !rule.getOrgUnitId().equals(orgId)) {
                continue;
            }
            int score = 0;
            if (ruleTool != null) {
                score += 50;
            }
            if (rule.getOrgUnitId() != null) {
                score += 30;
            }
            int pri = rule.getPriority() == null ? 100 : rule.getPriority();
            long id = rule.getId() == null ? Long.MAX_VALUE : rule.getId();
            if (best == null
                    || score > bestScore
                    || (score == bestScore && pri < bestPriority)
                    || (score == bestScore && pri == bestPriority && id < bestId)) {
                best = rule;
                bestScore = score;
                bestPriority = pri;
                bestId = id;
            }
        }

        Workflow workflow;
        String source;
        if (best != null) {
            workflow = workflows.get(best.getWorkflowId());
            source = "BINDING";
        } else {
            workflow = workflowRepository.findByIsDefaultTrue()
                    .orElseGet(() -> workflowRepository.findByCode("STD_DISPOSITION").orElse(null));
            source = "DEFAULT";
        }
        if (workflow == null) {
            return new MatchedWorkflow(null, null, best, source);
        }
        WorkflowVersion published = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(workflow.getId(), STATUS_PUBLISHED)
                .orElse(null);
        return new MatchedWorkflow(workflow, published, best, source);
    }

    private String resolveToolTypeCode(Vulnerability vuln) {
        if (vuln == null) {
            return null;
        }
        if (vuln.getSourceTypeCode() != null && !vuln.getSourceTypeCode().isBlank()) {
            return vuln.getSourceTypeCode().trim();
        }
        if (vuln.getSourceTypeId() == null) {
            return null;
        }
        return sourceTypeRepository.findById(vuln.getSourceTypeId()).map(SourceType::getCode).orElse(null);
    }

    @Transactional
    public Map<String, Object> createBindingRule(String name, String toolTypeCode, Long orgUnitId,
                                                 Long workflowId, Integer priority, Boolean enabled) {
        requireText(name, "name");
        requireWorkflow(workflowId);
        if (orgUnitId != null && !orgUnitRepository.existsById(orgUnitId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "部门不存在");
        }
        OffsetDateTime now = OffsetDateTime.now();
        WorkflowBindingRule r = new WorkflowBindingRule();
        r.setName(name.trim());
        r.setToolTypeCode(blankToNull(toolTypeCode));
        r.setOrgUnitId(orgUnitId);
        r.setWorkflowId(workflowId);
        r.setPriority(priority == null ? 100 : priority);
        r.setEnabled(enabled == null || enabled);
        r.setCreatedAt(now);
        r.setUpdatedAt(now);
        return toRuleView(bindingRuleRepository.save(r), orgNameMap(), workflowNameMap());
    }

    @Transactional
    public Map<String, Object> updateBindingRule(Long id, String name, String toolTypeCode, Long orgUnitId,
                                                 Long workflowId, Integer priority, Boolean enabled) {
        WorkflowBindingRule r = bindingRuleRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "绑定规则不存在"));
        if (name != null && !name.isBlank()) {
            r.setName(name.trim());
        }
        if (toolTypeCode != null) {
            r.setToolTypeCode(blankToNull(toolTypeCode));
        }
        if (workflowId != null) {
            requireWorkflow(workflowId);
            r.setWorkflowId(workflowId);
        }
        // allow clearing org by sending orgUnitId explicitly via wrapper in controller
        r.setOrgUnitId(orgUnitId);
        if (orgUnitId != null && !orgUnitRepository.existsById(orgUnitId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "部门不存在");
        }
        if (priority != null) {
            r.setPriority(priority);
        }
        if (enabled != null) {
            r.setEnabled(enabled);
        }
        r.setUpdatedAt(OffsetDateTime.now());
        return toRuleView(bindingRuleRepository.save(r), orgNameMap(), workflowNameMap());
    }

    @Transactional
    public void deleteBindingRule(Long id) {
        if (!bindingRuleRepository.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "绑定规则不存在");
        }
        bindingRuleRepository.deleteById(id);
    }

    private Map<String, Object> toWorkflowSummary(Workflow w) {
        Optional<WorkflowVersion> published = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(w.getId(), STATUS_PUBLISHED);
        Optional<WorkflowVersion> draft = workflowVersionRepository
                .findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(w.getId(), STATUS_DRAFT);
        int stageCount = 0;
        if (published.isPresent()) {
            stageCount = countStages(published.get().getSnapshotJson());
        } else if (draft.isPresent()) {
            stageCount = countStages(draft.get().getSnapshotJson());
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", w.getId());
        m.put("code", w.getCode());
        m.put("name", w.getName());
        m.put("description", w.getDescription());
        m.put("enabled", w.getEnabled());
        m.put("isDefault", w.getIsDefault());
        m.put("allowTransitionAttachment", w.getAllowTransitionAttachment());
        m.put("publishedVersionNo", published.map(WorkflowVersion::getVersionNo).orElse(null));
        m.put("draftVersionNo", draft.map(WorkflowVersion::getVersionNo).orElse(null));
        m.put("draftVersionId", draft.map(WorkflowVersion::getId).orElse(null));
        m.put("publishedVersionId", published.map(WorkflowVersion::getId).orElse(null));
        m.put("stageCount", stageCount);
        m.put("createdAt", w.getCreatedAt());
        m.put("updatedAt", w.getUpdatedAt());
        return m;
    }

    private Map<String, Object> toVersionView(WorkflowVersion v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("workflowId", v.getWorkflowId());
        m.put("versionNo", v.getVersionNo());
        m.put("status", v.getStatus());
        m.put("publishedAt", v.getPublishedAt());
        m.put("stageCount", countStages(v.getSnapshotJson()));
        m.put("createdAt", v.getCreatedAt());
        m.put("updatedAt", v.getUpdatedAt());
        return m;
    }

    private Map<String, Object> toVersionDetail(WorkflowVersion v) {
        Map<String, Object> m = toVersionView(v);
        try {
            m.put("snapshot", objectMapper.readTree(v.getSnapshotJson()));
        } catch (Exception e) {
            m.put("snapshot", Map.of("stages", List.of(), "transitions", List.of()));
        }
        return m;
    }

    private Map<String, Object> toRuleView(WorkflowBindingRule r, Map<Long, String> orgNames, Map<Long, String> wfNames) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("name", r.getName());
        m.put("toolTypeCode", r.getToolTypeCode());
        m.put("orgUnitId", r.getOrgUnitId());
        m.put("orgUnitName", r.getOrgUnitId() == null ? null : orgNames.get(r.getOrgUnitId()));
        m.put("workflowId", r.getWorkflowId());
        m.put("workflowName", wfNames.get(r.getWorkflowId()));
        m.put("priority", r.getPriority());
        m.put("enabled", r.getEnabled());
        m.put("createdAt", r.getCreatedAt());
        m.put("updatedAt", r.getUpdatedAt());
        return m;
    }

    private Map<Long, String> orgNameMap() {
        Map<Long, String> m = new HashMap<>();
        for (OrgUnit o : orgUnitRepository.findAll()) {
            m.put(o.getId(), o.getName());
        }
        return m;
    }

    private Map<Long, String> workflowNameMap() {
        Map<Long, String> m = new HashMap<>();
        for (Workflow w : workflowRepository.findAll()) {
            m.put(w.getId(), w.getName());
        }
        return m;
    }

    private Workflow requireWorkflow(Long id) {
        return workflowRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "流程不存在"));
    }

    private String writeSnapshot(Object snapshot) {
        try {
            if (snapshot == null) {
                return EMPTY_SNAPSHOT;
            }
            if (snapshot instanceof String s) {
                objectMapper.readTree(s);
                return s;
            }
            return objectMapper.writeValueAsString(snapshot);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "snapshot 格式无效");
        }
    }

    private void validateSnapshot(String json, boolean forPublish) {
        try {
            JsonNode root = objectMapper.readTree(json);
            JsonNode stages = root.path("stages");
            JsonNode transitions = root.path("transitions");
            if (!stages.isArray() || !transitions.isArray()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "snapshot 须包含 stages/transitions 数组");
            }
            if (!forPublish) {
                return;
            }
            if (stages.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "发布前至少配置一个阶段");
            }
            Set<String> codes = new HashSet<>();
            int initialCount = 0;
            Set<String> terminals = new HashSet<>();
            for (JsonNode s : stages) {
                String code = text(s, "code");
                String type = text(s, "type");
                if (code == null || code.isBlank()) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "阶段编码不能为空");
                }
                if (!codes.add(code)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "阶段编码重复：" + code);
                }
                if ("INITIAL".equals(type)) {
                    initialCount++;
                }
                if ("TERMINAL".equals(type) || "ABNORMAL_TERMINAL".equals(type)) {
                    terminals.add(code);
                }
            }
            if (initialCount != 1) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "须且仅有一个初始阶段");
            }
            for (JsonNode t : transitions) {
                String from = text(t, "from");
                String to = text(t, "to");
                if (from == null || to == null || !codes.contains(from) || !codes.contains(to)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "流转边源/目标阶段无效");
                }
                if (terminals.contains(from)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "终态阶段不可配置出边：" + from);
                }
                if (t.path("approvalRequired").asBoolean(false)) {
                    JsonNode roles = t.path("approverRoleCodes");
                    JsonNode users = t.path("approverUserIds");
                    boolean hasRole = roles.isArray() && roles.size() > 0;
                    boolean hasUser = users.isArray() && users.size() > 0;
                    if (!hasRole && !hasUser) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                                "需审批的流转边须配置审批人（角色或用户）：" + from + " → " + to);
                    }
                }
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "snapshot 校验失败");
        }
    }

    private int countStages(String json) {
        try {
            JsonNode stages = objectMapper.readTree(json).path("stages");
            return stages.isArray() ? stages.size() : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    /** Full reference example with JSON unicode escapes (encoding-safe). */
    private static String defaultDraftSnapshot() {
        return "{\"stages\":["
                + "{\"code\":\"PENDING\",\"name\":\"\\u5f85\\u786e\\u8ba4\",\"sortOrder\":1,\"type\":\"INITIAL\",\"allowReassign\":true},"
                + "{\"code\":\"FIXING\",\"name\":\"\\u4fee\\u590d\\u4e2d\",\"sortOrder\":2,\"type\":\"IN_PROGRESS\",\"allowReassign\":true},"
                + "{\"code\":\"VERIFIED\",\"name\":\"\\u5df2\\u9a8c\\u8bc1\",\"sortOrder\":3,\"type\":\"IN_PROGRESS\",\"allowReassign\":false},"
                + "{\"code\":\"CLOSED\",\"name\":\"\\u5df2\\u5173\\u95ed\",\"sortOrder\":4,\"type\":\"TERMINAL\",\"allowReassign\":false},"
                + "{\"code\":\"FALSE_POSITIVE\",\"name\":\"\\u8bef\\u62a5\",\"sortOrder\":5,\"type\":\"ABNORMAL_TERMINAL\",\"allowReassign\":false}"
                + "],\"transitions\":["
                + "{\"from\":\"PENDING\",\"to\":\"FIXING\",\"type\":\"FORWARD\",\"trigger\":\"MANUAL\",\"condition\":\"\",\"allowedRoleCodes\":[\"APP_OWNER\",\"PLATFORM_ADMIN\"],\"approvalRequired\":false,\"approvalMode\":\"ANY\",\"approverRoleCodes\":[],\"approverUserIds\":[],\"remarkRequired\":\"OPTIONAL\",\"attachmentRequired\":\"NONE\"},"
                + "{\"from\":\"FIXING\",\"to\":\"VERIFIED\",\"type\":\"FORWARD\",\"trigger\":\"MANUAL\",\"condition\":\"\",\"allowedRoleCodes\":[\"APP_OWNER\",\"SUBSYSTEM_OWNER\",\"PLATFORM_ADMIN\"],\"approvalRequired\":false,\"approvalMode\":\"ANY\",\"approverRoleCodes\":[],\"approverUserIds\":[],\"remarkRequired\":\"OPTIONAL\",\"attachmentRequired\":\"OPTIONAL\"},"
                + "{\"from\":\"VERIFIED\",\"to\":\"CLOSED\",\"type\":\"FORWARD\",\"trigger\":\"RESCAN_PASS\",\"condition\":\"\",\"allowedRoleCodes\":[],\"approvalRequired\":false,\"approvalMode\":\"ANY\",\"approverRoleCodes\":[],\"approverUserIds\":[],\"remarkRequired\":\"NONE\",\"attachmentRequired\":\"NONE\"},"
                + "{\"from\":\"VERIFIED\",\"to\":\"FIXING\",\"type\":\"BACKWARD\",\"trigger\":\"RESCAN_FAIL\",\"condition\":\"\",\"allowedRoleCodes\":[\"PLATFORM_ADMIN\"],\"approvalRequired\":true,\"approvalMode\":\"ANY\",\"approverRoleCodes\":[\"PLATFORM_ADMIN\"],\"approverUserIds\":[],\"remarkRequired\":\"REQUIRED\",\"attachmentRequired\":\"REQUIRED\"},"
                + "{\"from\":\"PENDING\",\"to\":\"FALSE_POSITIVE\",\"type\":\"ABNORMAL\",\"trigger\":\"MANUAL\",\"condition\":\"\",\"allowedRoleCodes\":[\"PLATFORM_ADMIN\"],\"approvalRequired\":true,\"approvalMode\":\"ANY\",\"approverRoleCodes\":[\"PLATFORM_ADMIN\"],\"approverUserIds\":[],\"remarkRequired\":\"REQUIRED\",\"attachmentRequired\":\"OPTIONAL\"}"
                + "]}";
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static void requireText(String v, String field) {
        if (v == null || v.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " required");
        }
    }

    private static String blankToNull(String v) {
        if (v == null) return null;
        String t = v.trim();
        return t.isEmpty() ? null : t;
    }
}
