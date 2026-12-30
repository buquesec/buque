package com.vuln.platform.service;

import com.vuln.platform.discovery.AdapterRegistry;
import com.vuln.platform.discovery.DependencyTrackAdapter;
import com.vuln.platform.discovery.ToolAdapter;
import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.web.dto.IngestBatchResultDto;
import com.vuln.platform.web.dto.NormalizedFindingDto;
import com.vuln.platform.web.dto.SyncPreviewResponseDto;
import com.vuln.platform.web.dto.SyncPullRequestDto;
import com.vuln.platform.web.dto.SyncPullResponseDto;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import jakarta.annotation.PostConstruct;

@Service
@RequiredArgsConstructor
public class DiscoverySyncService {

    private final ToolInstanceRepository toolInstanceRepository;
    private final ToolTypeRepository toolTypeRepository;
    private final ScanTaskRepository scanTaskRepository;
    private final RawFindingRepository rawFindingRepository;
    private final AdapterRegistry adapterRegistry;
    private final CleansingService cleansingService;
    private final IngestService ingestService;
    private final ToolProjectAssetResolver toolProjectAssetResolver;
    private final AssetVersionService assetVersionService;
    private final AppSubsystemRepository appSubsystemRepository;
    private final PlatformTransactionManager transactionManager;
    private final ProfileStatsAggregationService profileStatsAggregationService;

    private TransactionTemplate requiresNewTx;

    @PostConstruct
    void initTx() {
        requiresNewTx = new TransactionTemplate(transactionManager);
        requiresNewTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Transactional(readOnly = true)
    public SyncPreviewResponseDto preview(SyncPullRequestDto request, int limit) {
        int max = Math.min(Math.max(limit, 1), 50);
        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        instance = prepareInstance(instance, toolType, request);
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        boolean hasSupplied = request.getPayloads() != null && !request.getPayloads().isEmpty();
        if (!hasSupplied) {
            adapter.validateConnection(instance);
        }
        ToolAdapter.PullResult pull = adapter.pull(instance, request.getPayloads());
        List<Map<String, Object>> samples = new ArrayList<>();
        int n = 0;
        for (Map<String, Object> payload : pull.payloads()) {
            if (n >= max) {
                break;
            }
            NormalizedFindingDto dto = cleansingService.cleanse(
                    instance.getCleansingProfileId(), instance.getCode(), payload);
            enrichFromPayload(dto, payload);
            toolProjectAssetResolver.resolve(
                    dto, payload, instance,
                    request.getDefaultProjectAssetId(),
                    request.getDefaultAppSystemId(),
                    request.getDefaultAppSubsystemId());

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("raw", payload);
            Map<String, Object> mapped = new LinkedHashMap<>();
            mapped.put("externalId", dto.getExternalId());
            mapped.put("title", dto.getTitle());
            mapped.put("severityLevel", dto.getSeverityLevel());
            mapped.put("vendorVulnId", dto.getVendorVulnId());
            mapped.put("vulnType", dto.getVulnType());
            mapped.put("location", dto.getLocation());
            mapped.put("projectAssetId", dto.getProjectAssetId());
            mapped.put("appSystemId", dto.getAppSystemId());
            mapped.put("appSubsystemId", dto.getAppSubsystemId());
            row.put("mapped", mapped);
            samples.add(row);
            n++;
        }
        return SyncPreviewResponseDto.builder()
                .totalPulled(pull.payloads().size())
                .previewCount(samples.size())
                .samples(samples)
                .build();
    }

    @Transactional
    public SyncPullResponseDto sync(SyncPullRequestDto request) {
        return sync(request, null);
    }

    @Transactional
    public SyncPullResponseDto sync(SyncPullRequestDto request, Long createdByUserId) {
        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        instance = prepareInstance(instance, toolType, request);
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }

        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        boolean hasSupplied = request.getPayloads() != null && !request.getPayloads().isEmpty();
        if (!hasSupplied) {
            adapter.validateConnection(instance);
        }
        ToolAdapter.PullResult pull = adapter.pull(instance, request.getPayloads());
        return ingestPull(instance, toolType, pull, request.getTaskName(),
                request.getDefaultProjectAssetId(), request.getDefaultAppSystemId(), request.getDefaultAppSubsystemId(),
                request.getDefaultAppSystemVersionId(), request.getDefaultAppSubsystemVersionId(),
                createdByUserId, null);
    }

    /**
     * 先把 CycloneDX SBOM 传到模块对应的 Dependency-Track 项目，再拉取漏洞入库。
     */
    @Transactional
    public SyncPullResponseDto syncWithBom(SyncPullRequestDto request, byte[] bom, String filename,
                                           Long createdByUserId, Long existingTaskId) {
        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        if (!"dependency-track".equalsIgnoreCase(toolType.getAdapterCode())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只有 Dependency-Track 实例可以上传 SBOM");
        }
        instance = prepareInstance(instance, toolType, request);
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        if (!(adapter instanceof DependencyTrackAdapter dependencyTrack)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "只有 Dependency-Track 实例可以上传 SBOM");
        }
        dependencyTrack.uploadBom(instance, bom, filename);
        ToolAdapter.PullResult pull = dependencyTrack.pull(instance, null);
        ScanTask existing = null;
        if (existingTaskId != null) {
            existing = scanTaskRepository.findById(existingTaskId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        }
        return ingestPull(instance, toolType, pull, request.getTaskName(),
                request.getDefaultProjectAssetId(), request.getDefaultAppSystemId(), request.getDefaultAppSubsystemId(),
                request.getDefaultAppSystemVersionId(), request.getDefaultAppSubsystemVersionId(),
                existing == null ? createdByUserId : existing.getCreatedBy(), existing);
    }

    /**
     * 将拉取结果写入已有扫描任务（平台代跑扫描的 INGEST 阶段）。
     */
    @Transactional
    public SyncPullResponseDto pullIntoExistingTask(Long scanTaskId, SyncPullRequestDto request) {
        ScanTask existing = scanTaskRepository.findById(scanTaskId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        instance = prepareInstance(instance, toolType, request);
        instance.setSyncCursor(null);
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        adapter.validateConnection(instance);
        ToolAdapter.PullResult pull = adapter.pull(instance, request.getPayloads());
        return ingestPull(instance, toolType, pull, existing.getName(),
                request.getDefaultProjectAssetId(), request.getDefaultAppSystemId(), request.getDefaultAppSubsystemId(),
                request.getDefaultAppSystemVersionId(), request.getDefaultAppSubsystemVersionId(),
                existing.getCreatedBy(), existing);
    }

    @Transactional
    public SyncPullResponseDto importFile(String toolInstanceCode,
                                          byte[] content,
                                          String formatHint,
                                          String taskName,
                                          Long defaultProjectAssetId,
                                          Long defaultAppSystemId,
                                          Long defaultAppSubsystemId,
                                          Long createdByUserId) {
        return importFile(toolInstanceCode, content, formatHint, taskName,
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                null, null, createdByUserId);
    }

    @Transactional
    public SyncPullResponseDto importFile(String toolInstanceCode,
                                          byte[] content,
                                          String formatHint,
                                          String taskName,
                                          Long defaultProjectAssetId,
                                          Long defaultAppSystemId,
                                          Long defaultAppSubsystemId,
                                          Long defaultAppSystemVersionId,
                                          Long defaultAppSubsystemVersionId,
                                          Long createdByUserId) {
        ToolInstance instance = toolInstanceRepository.findByCode(toolInstanceCode)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        ToolAdapter.PullResult pull;
        try {
            pull = adapter.parseFile(instance, content, formatHint);
        } catch (UnsupportedOperationException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    ex.getMessage() == null || ex.getMessage().isBlank()
                            ? "该工具不支持文件导入" : ex.getMessage());
        }
        return ingestPull(instance, toolType, pull, taskName != null ? taskName : "file-import-" + instance.getCode(),
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                defaultAppSystemVersionId, defaultAppSubsystemVersionId, createdByUserId, null);
    }

    @Transactional
    public SyncPullResponseDto ingestWebhook(String toolInstanceCode,
                                             Map<String, String> headers,
                                             byte[] body,
                                             Long defaultProjectAssetId,
                                             Long defaultAppSystemId,
                                             Long defaultAppSubsystemId) {
        ToolInstance instance = toolInstanceRepository.findByCode(toolInstanceCode)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        ToolAdapter adapter = adapterRegistry.require(toolType.getAdapterCode());
        ToolAdapter.PullResult pull = adapter.parseWebhook(instance, headers, body);
        return ingestPull(instance, toolType, pull, "webhook-" + instance.getCode(),
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                null, null, null, null);
    }

    @Transactional
    public SyncPullResponseDto ingestNormalizedBatch(String toolInstanceCode,
                                                     String taskName,
                                                     List<NormalizedFindingDto> findings,
                                                     Long defaultProjectAssetId,
                                                     Long defaultAppSystemId,
                                                     Long defaultAppSubsystemId) {
        return ingestNormalizedBatch(toolInstanceCode, taskName, findings,
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                null, null, null);
    }

    @Transactional
    public SyncPullResponseDto ingestNormalizedBatch(String toolInstanceCode,
                                                     String taskName,
                                                     List<NormalizedFindingDto> findings,
                                                     Long defaultProjectAssetId,
                                                     Long defaultAppSystemId,
                                                     Long defaultAppSubsystemId,
                                                     Long createdByUserId) {
        return ingestNormalizedBatch(toolInstanceCode, taskName, findings,
                defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                null, null, createdByUserId);
    }

    @Transactional
    public SyncPullResponseDto ingestNormalizedBatch(String toolInstanceCode,
                                                     String taskName,
                                                     List<NormalizedFindingDto> findings,
                                                     Long defaultProjectAssetId,
                                                     Long defaultAppSystemId,
                                                     Long defaultAppSubsystemId,
                                                     Long defaultAppSystemVersionId,
                                                     Long defaultAppSubsystemVersionId,
                                                     Long createdByUserId) {
        ToolInstance instance = toolInstanceRepository.findByCode(toolInstanceCode)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        OffsetDateTime now = OffsetDateTime.now();
        ScanTask task = new ScanTask();
        task.setName(taskName != null ? taskName : "open-batch-" + instance.getCode());
        task.setToolInstanceId(instance.getCode());
        task.setStatus("RUNNING");
        task.setStartedAt(now);
        task.setCreatedAt(now);
        applyTaskScope(task, createdByUserId, defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                defaultAppSystemVersionId, defaultAppSubsystemVersionId);
        task = scanTaskRepository.save(task);

        try {
            List<NormalizedFindingDto> prepared = new ArrayList<>();
            for (NormalizedFindingDto dto : findings) {
                if (dto.getToolInstanceId() == null || dto.getToolInstanceId().isBlank()) {
                    dto.setToolInstanceId(instance.getCode());
                }
                if (dto.getProjectAssetId() == null) {
                    dto.setProjectAssetId(defaultProjectAssetId);
                }
                if (dto.getAppSystemId() == null) {
                    dto.setAppSystemId(defaultAppSystemId);
                }
                if (dto.getAppSubsystemId() == null) {
                    dto.setAppSubsystemId(defaultAppSubsystemId);
                }
                if (dto.getSeverityLevel() != null) {
                    dto.setSeverityLevel(com.vuln.platform.util.SeverityLevels.normalize(dto.getSeverityLevel()));
                }
                prepared.add(dto);
            }
            IngestBatchResultDto ingest = ingestService.ingestFindings(task.getId(), prepared);
            task.setStatus("COMPLETED");
            task.setErrorMessage(null);
            task.setFinishedAt(OffsetDateTime.now());
            scanTaskRepository.save(task);
            instance.setLastSyncedAt(OffsetDateTime.now());
            instance.setUpdatedAt(OffsetDateTime.now());
            toolInstanceRepository.save(instance);

            refreshProfileStats(prepared, defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId);

            return SyncPullResponseDto.builder()
                    .scanTaskId(task.getId())
                    .syncJobId(ingest.getSyncJobId())
                    .rawUpserted(prepared.size())
                    .inserted(ingest.getInserted())
                    .updated(ingest.getUpdated())
                    .skipped(ingest.getSkipped())
                    .rejected(ingest.getRejected())
                    .autoClosed(ingest.getAutoClosed())
                    .gateResult(ingest.getGateResult())
                    .gateReason(ingest.getGateReason())
                    .build();
        } catch (RuntimeException e) {
            markTaskFailed(task.getId(), e);
            throw e;
        }
    }

    private SyncPullResponseDto ingestPull(ToolInstance instance,
                                           ToolType toolType,
                                           ToolAdapter.PullResult pull,
                                           String taskName,
                                           Long defaultProjectAssetId,
                                           Long defaultAppSystemId,
                                           Long defaultAppSubsystemId,
                                           Long defaultAppSystemVersionId,
                                           Long defaultAppSubsystemVersionId,
                                           Long createdByUserId,
                                           ScanTask existingTask) {
        OffsetDateTime now = OffsetDateTime.now();
        ScanTask task;
        if (existingTask != null) {
            task = existingTask;
            if (task.getStartedAt() == null) {
                task.setStartedAt(now);
            }
            task.setStatus("RUNNING");
            applyTaskScope(task, createdByUserId, defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                    defaultAppSystemVersionId, defaultAppSubsystemVersionId);
            task = scanTaskRepository.save(task);
        } else {
            task = new ScanTask();
            task.setName(taskName != null ? taskName
                    : "sync-" + instance.getCode() + "-" + now.toEpochSecond());
            task.setToolInstanceId(instance.getCode());
            task.setStatus("RUNNING");
            task.setStartedAt(now);
            task.setCreatedAt(now);
            applyTaskScope(task, createdByUserId, defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId,
                    defaultAppSystemVersionId, defaultAppSubsystemVersionId);
            task = scanTaskRepository.save(task);
        }

        try {
            List<NormalizedFindingDto> normalized = new ArrayList<>();
            int rawUpserted = 0;
            for (Map<String, Object> payload : pull.payloads()) {
                Object keyObj = payload.get("key");
                if (keyObj == null) {
                    keyObj = payload.get("externalId");
                }
                if (keyObj == null) {
                    continue;
                }
                String externalId = String.valueOf(keyObj);
                RawFinding raw = rawFindingRepository
                        .findByToolInstanceIdAndExternalId(instance.getCode(), externalId)
                        .orElseGet(RawFinding::new);
                raw.setToolInstanceId(instance.getCode());
                raw.setExternalId(externalId);
                raw.setPayload(payload);
                raw.setScanTaskId(task.getId());
                raw.setCreatedAt(raw.getCreatedAt() == null ? now : raw.getCreatedAt());
                raw = rawFindingRepository.save(raw);
                rawUpserted++;

                NormalizedFindingDto dto = cleansingService.cleanse(
                        instance.getCleansingProfileId(), instance.getCode(), payload);
                enrichFromPayload(dto, payload);
                if (dto.getRawFindingId() == null) {
                    dto.setRawFindingId("raw-" + raw.getId());
                }
                toolProjectAssetResolver.resolve(
                        dto, payload, instance,
                        defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId);
                normalized.add(dto);
            }

            IngestBatchResultDto ingest = ingestService.ingestFindings(task.getId(), normalized);
            task.setStatus("COMPLETED");
            task.setErrorMessage(null);
            task.setFinishedAt(OffsetDateTime.now());
            scanTaskRepository.save(task);

            toolInstanceRepository.findById(instance.getId()).ifPresent(db -> {
                if (pull.cursor() != null && !pull.cursor().isBlank()) {
                    db.setSyncCursor(pull.cursor());
                }
                db.setLastSyncedAt(OffsetDateTime.now());
                db.setUpdatedAt(OffsetDateTime.now());
                toolInstanceRepository.save(db);
            });

            refreshProfileStats(normalized, defaultProjectAssetId, defaultAppSystemId, defaultAppSubsystemId);

            return SyncPullResponseDto.builder()
                    .scanTaskId(task.getId())
                    .syncJobId(ingest.getSyncJobId())
                    .rawUpserted(rawUpserted)
                    .inserted(ingest.getInserted())
                    .updated(ingest.getUpdated())
                    .skipped(ingest.getSkipped())
                    .rejected(ingest.getRejected())
                    .autoClosed(ingest.getAutoClosed())
                    .gateResult(ingest.getGateResult())
                    .gateReason(ingest.getGateReason())
                    .build();
        } catch (RuntimeException e) {
            markTaskFailed(task.getId(), e);
            throw e;
        }
    }

    /**
     * Dependency-Track 重扫：按任务上的系统模块和模块版本重新拉取，不要求仓库地址。
     */
    @Transactional
    public SyncPullResponseDto rerunDependencyTrack(Long taskId) {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        String status = task.getStatus() == null ? "" : task.getStatus().toUpperCase(Locale.ROOT);
        if ("RUNNING".equals(status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "任务正在执行，请勿重复提交");
        }
        if (task.getToolInstanceId() == null || task.getToolInstanceId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "任务未绑定工具实例");
        }
        SyncPullRequestDto request = new SyncPullRequestDto();
        request.setToolInstanceCode(task.getToolInstanceId());
        request.setTaskName(task.getName());
        request.setDefaultProjectAssetId(task.getProjectAssetId());
        request.setDefaultAppSystemId(task.getAppSystemId());
        request.setDefaultAppSubsystemId(task.getAppSubsystemId());
        request.setDefaultAppSystemVersionId(task.getAppSystemVersionId());
        request.setDefaultAppSubsystemVersionId(task.getAppSubsystemVersionId());
        return pullIntoExistingTask(taskId, request);
    }

    public boolean isDependencyTrackTask(Long taskId) {
        ScanTask task = scanTaskRepository.findById(taskId).orElse(null);
        if (task == null || task.getToolInstanceId() == null) {
            return false;
        }
        return toolInstanceRepository.findByCode(task.getToolInstanceId())
                .flatMap(instance -> toolTypeRepository.findById(instance.getToolTypeId()))
                .map(type -> "dependency-track".equalsIgnoreCase(type.getAdapterCode()))
                .orElse(false);
    }

    private ToolInstance prepareInstance(ToolInstance base, ToolType toolType, SyncPullRequestDto request) {
        ToolInstance instance = applyTaskConfig(base, request.getTaskConfig());
        if (toolType == null || !"dependency-track".equalsIgnoreCase(toolType.getAdapterCode())) {
            return instance;
        }
        if (request.getPayloads() != null && !request.getPayloads().isEmpty()) {
            return instance == base ? copyInstance(base, authOf(base)) : instance;
        }
        if (request.getDefaultAppSubsystemId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择系统模块");
        }
        AppSubsystem subsystem = appSubsystemRepository.findById(request.getDefaultAppSubsystemId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统模块不存在"));
        if (subsystem.getName() == null || subsystem.getName().isBlank()
                || subsystem.getCode() == null || subsystem.getCode().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统模块缺少名称或编码");
        }
        AppSubsystemVersion version = assetVersionService.resolveSubsystemVersion(
                subsystem.getId(), request.getDefaultAppSubsystemVersionId());
        if (version == null || version.getVersion() == null || version.getVersion().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请为系统模块维护版本");
        }
        Map<String, Object> auth = new LinkedHashMap<>();
        if (instance.getAuthConfig() != null) {
            auth.putAll(instance.getAuthConfig());
        }
        auth.put("dtProjectName", subsystem.getName().trim() + "（" + subsystem.getCode().trim() + "）");
        auth.put("dtProjectVersion", version.getVersion().trim());
        auth.put("dtModuleCode", subsystem.getCode().trim());
        if (request.getDefaultProjectAssetId() != null) {
            auth.put("projectAssetId", request.getDefaultProjectAssetId());
        }
        Long systemId = request.getDefaultAppSystemId() != null
                ? request.getDefaultAppSystemId() : subsystem.getAppSystemId();
        if (systemId != null) {
            auth.put("appSystemId", systemId);
        }
        auth.put("appSubsystemId", subsystem.getId());
        return copyInstance(instance, auth);
    }

    private static Map<String, Object> authOf(ToolInstance instance) {
        Map<String, Object> auth = new LinkedHashMap<>();
        if (instance.getAuthConfig() != null) {
            auth.putAll(instance.getAuthConfig());
        }
        return auth;
    }

    /**
     * 任务级配置覆盖实例 auth（内存副本，不写回库）。
     * sonarProjectKey / projectKeys 优先；仓库 URL 仅在非 VCS 地址时才当作 projectKeys（兼容旧「仅拉取」）。
     */
    private static ToolInstance applyTaskConfig(ToolInstance base, Map<String, Object> taskConfig) {
        if (taskConfig == null || taskConfig.isEmpty()) {
            return base;
        }
        Map<String, Object> auth = new LinkedHashMap<>();
        if (base.getAuthConfig() != null) {
            auth.putAll(base.getAuthConfig());
        }
        String sonarKey = configStr(taskConfig, "sonarProjectKey", "projectKey");
        Object projectKeysObj = taskConfig.get("projectKeys");
        if (sonarKey != null) {
            auth.put("projectKeys", List.of(sonarKey));
        } else if (projectKeysObj instanceof List<?> list && !list.isEmpty()) {
            auth.put("projectKeys", list.stream().map(String::valueOf).toList());
        } else if (projectKeysObj instanceof String s && !s.isBlank()) {
            auth.put("projectKeys", List.of(s.trim()));
        }

        String repositoryUrl = configStr(taskConfig, "repositoryUrl", "repoUrl", "repository");
        if (repositoryUrl != null) {
            auth.put("repositoryUrl", repositoryUrl);
            if (!auth.containsKey("projectKeys") && !looksLikeVcsUrl(repositoryUrl)) {
                auth.put("projectKeys", List.of(repositoryUrl));
            }
        }
        String branch = configStr(taskConfig, "branch");
        if (branch != null) {
            auth.put("branch", branch);
        }
        String username = configStr(taskConfig, "username", "account", "user");
        if (username != null) {
            auth.put("username", username);
        }
        String password = configStr(taskConfig, "password");
        if (password != null) {
            auth.put("password", password);
            Object token = auth.get("token");
            if (token == null || String.valueOf(token).isBlank() || "demo".equalsIgnoreCase(String.valueOf(token))) {
                auth.put("token", password);
            }
            auth.remove("demo");
        }
        return copyInstance(base, auth);
    }

    private static ToolInstance copyInstance(ToolInstance base, Map<String, Object> auth) {
        ToolInstance copy = new ToolInstance();
        copy.setId(base.getId());
        copy.setCode(base.getCode());
        copy.setName(base.getName());
        copy.setToolTypeId(base.getToolTypeId());
        copy.setBaseUrl(base.getBaseUrl());
        copy.setAuthConfig(auth);
        copy.setCleansingProfileId(base.getCleansingProfileId());
        copy.setStatus(base.getStatus());
        copy.setIntegrationMethod(base.getIntegrationMethod());
        copy.setSyncCursor(base.getSyncCursor());
        copy.setLastSyncedAt(base.getLastSyncedAt());
        copy.setCreatedAt(base.getCreatedAt());
        copy.setUpdatedAt(base.getUpdatedAt());
        return copy;
    }

    private static boolean looksLikeVcsUrl(String url) {
        String u = url.toLowerCase(Locale.ROOT);
        return u.startsWith("http://") || u.startsWith("https://") || u.startsWith("git@")
                || u.startsWith("ssh://") || u.startsWith("svn://") || u.endsWith(".git");
    }

    private static String configStr(Map<String, Object> cfg, String... keys) {
        for (String key : keys) {
            Object v = cfg.get(key);
            if (v == null) {
                continue;
            }
            String s = String.valueOf(v).trim();
            if (!s.isEmpty()) {
                return s;
            }
        }
        return null;
    }

    private void applyTaskScope(ScanTask task,
                                Long createdByUserId,
                                Long projectAssetId,
                                Long appSystemId,
                                Long appSubsystemId,
                                Long appSystemVersionId,
                                Long appSubsystemVersionId) {
        if (createdByUserId != null) {
            task.setCreatedBy(createdByUserId);
            task.markHandledBy(createdByUserId);
        }
        if (projectAssetId != null) {
            task.setProjectAssetId(projectAssetId);
        }
        if (appSystemId != null) {
            task.setAppSystemId(appSystemId);
        }
        if (appSubsystemId != null) {
            task.setAppSubsystemId(appSubsystemId);
        }
        if (appSystemId != null) {
            AppSystemVersion sv = assetVersionService.resolveSystemVersion(appSystemId, appSystemVersionId);
            if (sv != null) {
                task.setAppSystemVersionId(sv.getId());
                task.setAppSystemVersion(sv.getVersion());
            }
        }
        if (appSubsystemId != null) {
            AppSubsystemVersion ssv = assetVersionService.resolveSubsystemVersion(appSubsystemId, appSubsystemVersionId);
            if (ssv != null) {
                task.setAppSubsystemVersionId(ssv.getId());
                task.setAppSubsystemVersion(ssv.getVersion());
            }
        }
    }

    /** 独立事务写入失败状态，避免外层回滚冲掉异常记录 */
    private void markTaskFailed(Long taskId, Throwable e) {
        String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        if (msg.length() > 4000) {
            msg = msg.substring(0, 4000);
        }
        final String errorMsg = msg;
        requiresNewTx.executeWithoutResult(status -> {
            scanTaskRepository.findById(taskId).ifPresent(task -> {
                task.setStatus("FAILED");
                task.setErrorMessage(errorMsg);
                task.setFinishedAt(OffsetDateTime.now());
                scanTaskRepository.save(task);
            });
        });
    }

    /** 入库后刷新画像日统计，漏洞画像图表可立即看到数据 */
    private void refreshProfileStats(List<NormalizedFindingDto> findings,
                                     Long defaultProjectAssetId,
                                     Long defaultAppSystemId,
                                     Long defaultAppSubsystemId) {
        try {
            java.util.Set<Long> projects = new java.util.LinkedHashSet<>();
            java.util.Set<Long> systems = new java.util.LinkedHashSet<>();
            java.util.Set<Long> subsystems = new java.util.LinkedHashSet<>();
            if (defaultProjectAssetId != null) {
                projects.add(defaultProjectAssetId);
            }
            if (defaultAppSystemId != null) {
                systems.add(defaultAppSystemId);
            }
            if (defaultAppSubsystemId != null) {
                subsystems.add(defaultAppSubsystemId);
            }
            if (findings != null) {
                for (NormalizedFindingDto f : findings) {
                    if (f.getProjectAssetId() != null) {
                        projects.add(f.getProjectAssetId());
                    }
                    if (f.getAppSystemId() != null) {
                        systems.add(f.getAppSystemId());
                    }
                    if (f.getAppSubsystemId() != null) {
                        subsystems.add(f.getAppSubsystemId());
                    }
                }
            }
            for (Long id : projects) {
                profileStatsAggregationService.refreshScope(ScopeType.PROJECT, id, true);
            }
            for (Long id : systems) {
                profileStatsAggregationService.refreshScope(ScopeType.APP_SYSTEM, id, true);
            }
            for (Long id : subsystems) {
                profileStatsAggregationService.refreshScope(ScopeType.APP_SUBSYSTEM, id, true);
            }
        } catch (Exception e) {
            // 统计失败不影响入库主流程
        }
    }

    /** 清洗规则未覆盖时，从 payload 补齐 SCA 等扩展字段。 */
    private void enrichFromPayload(NormalizedFindingDto dto, Map<String, Object> payload) {
        if (blankToNull(dto.getSourceTypeCode()) == null) {
            String sourceType = configStr(payload, "sourceTypeCode", "sourceType", "source_type", "来源类型");
            if (sourceType != null) {
                dto.setSourceTypeCode(sourceType);
            }
        }
        if (dto.getCveId() == null && payload.get("cveId") != null) {
            dto.setCveId(String.valueOf(payload.get("cveId")));
        }
        if (dto.getComponentName() == null && payload.get("componentName") != null) {
            dto.setComponentName(String.valueOf(payload.get("componentName")));
        }
        if (dto.getAffectedVersionRange() == null && payload.get("affectedVersionRange") != null) {
            dto.setAffectedVersionRange(String.valueOf(payload.get("affectedVersionRange")));
        }
        if (dto.getFixedVersion() == null && payload.get("fixedVersion") != null) {
            dto.setFixedVersion(String.valueOf(payload.get("fixedVersion")));
        }
        if (dto.getFingerprint() == null && payload.get("fingerprint") != null) {
            dto.setFingerprint(String.valueOf(payload.get("fingerprint")));
        }
    }

    private static String blankToNull(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        return s.trim();
    }
}
