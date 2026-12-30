package com.vuln.platform.service;

import com.vuln.platform.discovery.SonarQubeAdapter;
import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.ToolInstance;
import com.vuln.platform.domain.ToolType;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ScanTaskRepository;
import com.vuln.platform.repository.ToolInstanceRepository;
import com.vuln.platform.repository.ToolTypeRepository;
import com.vuln.platform.util.TaskRepoCreds;
import com.vuln.platform.web.dto.SyncPullRequestDto;
import com.vuln.platform.web.dto.SyncPullResponseDto;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskExecutor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import jakarta.annotation.PostConstruct;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;

/**
 * 平台代跑：克隆 Git/SVN → sonar-scanner 上报 → 等 CE → 拉取入库。
 */
@Slf4j
@Service
public class SonarScanOrchestrator {

    private static final Pattern CE_TASK_ID = Pattern.compile("ceTaskId[=:]\\s*([A-Za-z0-9_-]+)");
    private static final Pattern CE_TASK_URL = Pattern.compile("/api/ce/task\\?id=([A-Za-z0-9_-]+)");

    private final ScanTaskRepository scanTaskRepository;
    private final ToolInstanceRepository toolInstanceRepository;
    private final ToolTypeRepository toolTypeRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ScannerPackageService scannerPackageService;
    private final DiscoverySyncService discoverySyncService;
    private final SonarQubeAdapter sonarQubeAdapter;
    private final AssetVersionService assetVersionService;
    private final PlatformTransactionManager transactionManager;
    private final TaskExecutor sonarScanExecutor;
    private final com.vuln.platform.discovery.ToolExchangeLogger toolExchangeLogger;

    private TransactionTemplate tx;
    private final Semaphore scanSlots = new Semaphore(2);
    private final ConcurrentHashMap<Long, RepoCreds> credsByTask = new ConcurrentHashMap<>();

    @Value("${vuln.sonar.scan.ce-timeout-ms:1800000}")
    private long ceTimeoutMs;

    /**
     * 是否写入 sonar.branch.name。Community Edition 不支持分支分析，默认 false。
     */
    @Value("${vuln.sonar.scan.send-branch-name:false}")
    private boolean sendBranchName;

    public SonarScanOrchestrator(ScanTaskRepository scanTaskRepository,
                                 ToolInstanceRepository toolInstanceRepository,
                                 ToolTypeRepository toolTypeRepository,
                                 AppSystemRepository appSystemRepository,
                                 AppSubsystemRepository appSubsystemRepository,
                                 ScannerPackageService scannerPackageService,
                                 DiscoverySyncService discoverySyncService,
                                 SonarQubeAdapter sonarQubeAdapter,
                                 AssetVersionService assetVersionService,
                                 PlatformTransactionManager transactionManager,
                                 @Qualifier("sonarScanExecutor") TaskExecutor sonarScanExecutor,
                                 com.vuln.platform.discovery.ToolExchangeLogger toolExchangeLogger) {
        this.scanTaskRepository = scanTaskRepository;
        this.toolInstanceRepository = toolInstanceRepository;
        this.toolTypeRepository = toolTypeRepository;
        this.appSystemRepository = appSystemRepository;
        this.appSubsystemRepository = appSubsystemRepository;
        this.scannerPackageService = scannerPackageService;
        this.discoverySyncService = discoverySyncService;
        this.sonarQubeAdapter = sonarQubeAdapter;
        this.assetVersionService = assetVersionService;
        this.transactionManager = transactionManager;
        this.sonarScanExecutor = sonarScanExecutor;
        this.toolExchangeLogger = toolExchangeLogger;
    }

    @PostConstruct
    void init() {
        tx = new TransactionTemplate(transactionManager);
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /**
     * API 重启后，内存中的异步扫描线程已丢失；清理/续跑残留的 RUNNING 任务，避免界面一直「进行中」。
     */
    @EventListener(ApplicationReadyEvent.class)
    public void recoverOrphanedScans() {
        Thread t = new Thread(() -> {
            try {
                List<ScanTask> orphans = scanTaskRepository.findByStatusIn(List.of("RUNNING", "PENDING"));
                for (ScanTask task : orphans) {
                    if (task.getRepoUrl() == null || task.getRepoUrl().isBlank()) {
                        continue;
                    }
                    String phase = task.getScanPhase() == null ? "" : task.getScanPhase().toUpperCase(Locale.ROOT);
                    if ("WAIT_CE".equals(phase) || "INGEST".equals(phase) || "SCAN".equals(phase)) {
                        tryResumeAfterScanner(task);
                    } else {
                        failTask(task.getId(), "服务重启导致扫描任务中断，请重新执行", task.getWorkspacePath());
                    }
                }
            } catch (Exception e) {
                log.warn("recover orphaned sonar scans failed: {}", e.getMessage());
            }
        }, "sonar-scan-orphan-recover");
        t.setDaemon(true);
        t.start();
    }

    private void tryResumeAfterScanner(ScanTask task) {
        Long taskId = task.getId();
        Path workspace = task.getWorkspacePath() != null
                ? Path.of(task.getWorkspacePath())
                : scannerPackageService.storageRoot().resolve("workspaces").resolve("task-" + taskId);
        Path logFile = workspace.resolve("scanner.log");
        try {
            if (!Files.isRegularFile(logFile)) {
                failTask(taskId, "服务重启导致扫描中断（无 scanner 日志），请重新执行", workspace.toString());
                return;
            }
            String logText = Files.readString(logFile, StandardCharsets.UTF_8);
            if (!logText.contains("EXECUTION SUCCESS") && !logText.contains("ANALYSIS SUCCESSFUL")) {
                failTask(taskId, "服务重启导致扫描中断，请重新执行", workspace.toString());
                return;
            }
            ToolInstance instance = toolInstanceRepository.findByCode(task.getToolInstanceId())
                    .orElseThrow(() -> new IllegalStateException("tool instance missing"));
            String ceTaskId = parseCeTaskId(logText);
            updateTask(taskId, t -> t.setScanPhase("WAIT_CE"));
            if (ceTaskId != null && !ceTaskId.isBlank()) {
                try {
                    sonarQubeAdapter.waitForCeTask(instance, ceTaskId, Math.min(ceTimeoutMs, 120_000L), 3_000L);
                } catch (ResponseStatusException e) {
                    // CE 可能早已成功；继续尝试入库
                    log.warn("task {} CE wait on recover: {}", taskId, e.getReason());
                }
            }
            updateTask(taskId, t -> t.setScanPhase("INGEST"));
            SyncPullRequestDto ingestReq = buildIngestRequest(buildRequestFromTask(task, null, null), task);
            SyncPullResponseDto ingest = discoverySyncService.pullIntoExistingTask(taskId, ingestReq);
            updateTask(taskId, t -> {
                t.setStatus("COMPLETED");
                t.setScanPhase("INGEST");
                t.setErrorMessage(null);
                t.setFinishedAt(OffsetDateTime.now());
            });
            log.info("Recovered sonar scan task {} after restart: inserted={} updated={}",
                    taskId, ingest.getInserted(), ingest.getUpdated());
        } catch (Exception e) {
            log.error("Failed to resume sonar scan task {}", taskId, e);
            String msg = e instanceof ResponseStatusException rse && rse.getReason() != null
                    ? rse.getReason()
                    : (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            failTask(taskId, "服务重启后续跑失败: " + msg + "；请重新执行", workspace.toString());
        }
    }

    public static boolean hasRepositoryUrl(SyncPullRequestDto request) {
        if (request == null || request.getTaskConfig() == null) {
            return false;
        }
        String url = str(request.getTaskConfig().get("repositoryUrl"));
        if (url == null) {
            url = str(request.getTaskConfig().get("repoUrl"));
        }
        return url != null && !url.isBlank();
    }

    /**
     * 创建 PENDING 任务并异步执行；本次填写的仓库凭据写入任务。
     */
    public SyncPullResponseDto enqueue(SyncPullRequestDto request, Long createdByUserId) {
        Map<String, Object> cfg = request.getTaskConfig() == null ? Map.of() : request.getTaskConfig();
        String repoUrl = firstNonBlank(str(cfg.get("repositoryUrl")), str(cfg.get("repoUrl")));
        if (repoUrl == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仓库地址不能为空");
        }
        String branch = firstNonBlank(str(cfg.get("branch")), str(cfg.get("repoBranch")), "main");
        RepoRef ref = splitRepoUrlAndBranch(repoUrl, branch);
        repoUrl = ref.url();
        branch = ref.branch();
        String repoType = normalizeRepoType(firstNonBlank(str(cfg.get("repoType")), str(cfg.get("vcsType"))), repoUrl);
        String username = firstNonBlank(str(cfg.get("username")), str(cfg.get("account")), str(cfg.get("user")));
        String password = str(cfg.get("password"));

        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        ToolType toolType = toolTypeRepository.findById(instance.getToolTypeId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "tool type missing"));
        if (!"sonarqube".equalsIgnoreCase(toolType.getAdapterCode())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "平台代跑扫描仅支持 SonarQube 工具实例");
        }
        if (instance.getCleansingProfileId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cleansing profile not bound");
        }
        if (SonarQubeAdapter.isDemoConfig(instance)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "演示配置无法代跑扫描，请配置真实 SonarQube Token");
        }
        if (!scannerPackageService.scannerAvailable()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "未找到可用 Scanner：请在「集成配置」上传安装包，或配置 vuln.sonar.scanner-home");
        }
        RepoCreds creds = resolveRepoCreds(instance, username, password);

        String sonarKey = resolveSonarProjectKey(request, cfg);
        OffsetDateTime now = OffsetDateTime.now();
        ScanTask task = new ScanTask();
        task.setName(request.getTaskName() != null && !request.getTaskName().isBlank()
                ? request.getTaskName()
                : "scan-" + instance.getCode() + "-" + now.toEpochSecond());
        task.setToolInstanceId(instance.getCode());
        task.setStatus("PENDING");
        task.setScanPhase(null);
        task.setCreatedAt(now);
        task.setRepoType(repoType);
        task.setRepoUrl(repoUrl);
        task.setRepoBranch(branch);
        TaskRepoCreds.applyUserOverride(task, instance, username, password, false);
        task.setSonarProjectKey(sonarKey);
        if (createdByUserId != null) {
            task.setCreatedBy(createdByUserId);
            task.markHandledBy(createdByUserId);
        }
        applyScope(task, request);
        task = scanTaskRepository.save(task);

        credsByTask.put(task.getId(), creds);
        final Long taskId = task.getId();
        sonarScanExecutor.execute(() -> runJob(taskId, request));

        return SyncPullResponseDto.builder()
                .scanTaskId(task.getId())
                .syncJobId(null)
                .rawUpserted(0)
                .inserted(0)
                .updated(0)
                .skipped(0)
                .rejected(0)
                .asyncAccepted(true)
                .status("PENDING")
                .message("已提交扫描任务")
                .build();
    }

    /**
     * 探测 Git/SVN 是否可访问（不克隆全量代码）。凭据优先用本次填写，否则用工具实例配置。
     */
    public Map<String, Object> testRepoConnectivity(SyncPullRequestDto request) {
        if (request == null || request.getToolInstanceCode() == null || request.getToolInstanceCode().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "toolInstanceCode required");
        }
        Map<String, Object> cfg = request.getTaskConfig() == null ? Map.of() : request.getTaskConfig();
        String repoUrl = firstNonBlank(str(cfg.get("repositoryUrl")), str(cfg.get("repoUrl")));
        if (repoUrl == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仓库地址不能为空");
        }
        String branchInput = firstNonBlank(str(cfg.get("branch")), str(cfg.get("repoBranch")));
        RepoRef ref = splitRepoUrlAndBranch(repoUrl, branchInput != null ? branchInput : "main");
        repoUrl = ref.url();
        String branch = branchInput == null || branchInput.isBlank() ? null : ref.branch();
        String repoType = normalizeRepoType(firstNonBlank(str(cfg.get("repoType")), str(cfg.get("vcsType"))), repoUrl);
        ToolInstance instance = toolInstanceRepository.findByCode(request.getToolInstanceCode())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "tool instance not found"));
        String username = firstNonBlank(str(cfg.get("username")), str(cfg.get("account")), str(cfg.get("user")));
        String password = str(cfg.get("password"));
        RepoCreds creds = resolveRepoCreds(instance, username, password);
        try {
            probeRepo(repoType, repoUrl, branch, creds);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "仓库连通失败: " + msg, e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("message", ("SVN".equals(repoType) ? "SVN" : "Git") + " 仓库连通成功");
        return out;
    }

    /**
     * 对已有任务重新执行（失败/完成/待开始可重跑；执行中不可）。
     * 账号密码优先用本次传入，否则用任务已保存凭据，再回退工具实例。
     */
    public SyncPullResponseDto rerun(Long taskId, Map<String, Object> body, Long operatorId) {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        String status = task.getStatus() == null ? "" : task.getStatus().toUpperCase(Locale.ROOT);
        if ("RUNNING".equals(status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "任务正在执行，请勿重复提交");
        }
        if (task.getRepoUrl() == null || task.getRepoUrl().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "任务无仓库地址，无法重扫");
        }
        if (task.getToolInstanceId() == null || task.getToolInstanceId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "任务未绑定工具实例");
        }

        Map<String, Object> cfg = body == null ? Map.of() : body;
        String username = firstNonBlank(str(cfg.get("username")), str(cfg.get("account")), str(cfg.get("user")),
                task.getRepoUsername());
        String password = isBlankOrMasked(str(cfg.get("password"))) ? task.getRepoPassword() : str(cfg.get("password"));

        // 允许重跑时顺带改仓库/分支（与编辑一致，写回任务）
        if (cfg.containsKey("repoType") || cfg.containsKey("repoUrl") || cfg.containsKey("repoBranch")
                || cfg.containsKey("name") || cfg.containsKey("sonarProjectKey")) {
            tx.executeWithoutResult(st -> scanTaskRepository.findById(taskId).ifPresent(t -> {
                if (cfg.containsKey("name") && str(cfg.get("name")) != null) {
                    t.setName(str(cfg.get("name")));
                }
                if (cfg.containsKey("repoType") && str(cfg.get("repoType")) != null) {
                    String rt = str(cfg.get("repoType"));
                    t.setRepoType(rt.toUpperCase(Locale.ROOT).startsWith("SVN") ? "SVN" : "GIT");
                }
                if (cfg.containsKey("repoUrl") && str(cfg.get("repoUrl")) != null) {
                    String rawUrl = str(cfg.get("repoUrl"));
                    String rawBranch = cfg.containsKey("repoBranch")
                            ? str(cfg.get("repoBranch"))
                            : t.getRepoBranch();
                    RepoRef ref = splitRepoUrlAndBranch(rawUrl, rawBranch != null ? rawBranch : "main");
                    t.setRepoUrl(ref.url());
                    t.setRepoBranch(ref.branch());
                } else if (cfg.containsKey("repoBranch")) {
                    t.setRepoBranch(str(cfg.get("repoBranch")));
                }
                if (cfg.containsKey("sonarProjectKey")) {
                    t.setSonarProjectKey(str(cfg.get("sonarProjectKey")));
                }
                scanTaskRepository.save(t);
            }));
        }

        updateTask(taskId, t -> {
            t.setStatus("PENDING");
            t.setScanPhase("QUEUED");
            t.setErrorMessage(null);
            t.setFinishedAt(null);
            t.setStartedAt(null);
            t.setWorkspacePath(null);
            t.markHandledBy(operatorId);
        });

        ScanTask latest = scanTaskRepository.findById(taskId).orElseThrow();
        ToolInstance instance = toolInstanceRepository.findByCode(latest.getToolInstanceId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "task tool instance missing"));
        RepoCreds creds = resolveRepoCreds(instance, username, password);
        SyncPullRequestDto request = buildRequestFromTask(latest, creds.username(), creds.password());
        credsByTask.put(taskId, creds);
        sonarScanExecutor.execute(() -> runJob(taskId, request));

        return SyncPullResponseDto.builder()
                .scanTaskId(taskId)
                .syncJobId(null)
                .rawUpserted(0)
                .inserted(0)
                .updated(0)
                .skipped(0)
                .rejected(0)
                .asyncAccepted(true)
                .status("PENDING")
                .message("已重新提交扫描任务")
                .build();
    }

    /**
     * 仅从 Sonar 拉取已有分析结果并入库，不克隆仓库、不触发 scanner。
     */
    public SyncPullResponseDto syncPullOnly(Long taskId, Long operatorId) {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "scan task not found"));
        String status = task.getStatus() == null ? "" : task.getStatus().toUpperCase(Locale.ROOT);
        if ("RUNNING".equals(status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "任务正在执行，请勿重复提交");
        }
        if (task.getToolInstanceId() == null || task.getToolInstanceId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "任务未绑定工具实例");
        }
        String sonarKey = firstNonBlank(task.getSonarProjectKey());
        if (sonarKey == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "任务未配置 Sonar 项目 Key，无法仅拉取；请先完整扫描一次或编辑补全");
        }

        updateTask(taskId, t -> {
            t.setStatus("PENDING");
            t.setScanPhase("QUEUED");
            t.setErrorMessage(null);
            t.setFinishedAt(null);
            t.setStartedAt(null);
            t.markHandledBy(operatorId);
        });

        ScanTask latest = scanTaskRepository.findById(taskId).orElseThrow();
        SyncPullRequestDto request = buildRequestFromTask(latest, null, null);
        sonarScanExecutor.execute(() -> runSyncPullOnly(taskId, request));

        return SyncPullResponseDto.builder()
                .scanTaskId(taskId)
                .syncJobId(null)
                .rawUpserted(0)
                .inserted(0)
                .updated(0)
                .skipped(0)
                .rejected(0)
                .asyncAccepted(true)
                .status("PENDING")
                .message("已提交拉取同步（不扫描，仅同步 Sonar 现有结果）")
                .build();
    }

    private void runSyncPullOnly(Long taskId, SyncPullRequestDto request) {
        try {
            updateTask(taskId, t -> {
                t.setStatus("RUNNING");
                t.setStartedAt(OffsetDateTime.now());
                t.setFinishedAt(null);
                t.setErrorMessage(null);
                t.setScanPhase("INGEST");
            });
            ScanTask task = scanTaskRepository.findById(taskId)
                    .orElseThrow(() -> new IllegalStateException("scan task missing: " + taskId));
            SyncPullRequestDto ingestReq = buildIngestRequest(request, task);
            SyncPullResponseDto ingest = discoverySyncService.pullIntoExistingTask(taskId, ingestReq);
            updateTask(taskId, t -> {
                t.setStatus("COMPLETED");
                t.setScanPhase("INGEST");
                t.setErrorMessage(null);
                t.setFinishedAt(OffsetDateTime.now());
            });
            log.info("Sonar sync-pull-only task {} done: inserted={} updated={} autoClosed={}",
                    taskId, ingest.getInserted(), ingest.getUpdated(), ingest.getAutoClosed());
        } catch (Exception e) {
            String msg = e instanceof ResponseStatusException rse && rse.getReason() != null
                    ? rse.getReason()
                    : (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            failTask(taskId, "拉取同步失败: " + msg, null);
        }
    }

    private SyncPullRequestDto buildRequestFromTask(ScanTask task, String username, String password) {
        SyncPullRequestDto req = new SyncPullRequestDto();
        req.setToolInstanceCode(task.getToolInstanceId());
        req.setTaskName(task.getName());
        req.setDefaultProjectAssetId(task.getProjectAssetId());
        req.setDefaultAppSystemId(task.getAppSystemId());
        req.setDefaultAppSubsystemId(task.getAppSubsystemId());
        req.setDefaultAppSystemVersionId(task.getAppSystemVersionId());
        req.setDefaultAppSubsystemVersionId(task.getAppSubsystemVersionId());
        Map<String, Object> cfg = new LinkedHashMap<>();
        if (task.getRepoType() != null) {
            cfg.put("repoType", task.getRepoType());
        }
        cfg.put("repositoryUrl", task.getRepoUrl());
        if (task.getRepoBranch() != null) {
            cfg.put("branch", task.getRepoBranch());
        }
        if (task.getSonarProjectKey() != null) {
            cfg.put("sonarProjectKey", task.getSonarProjectKey());
        }
        if (username != null) {
            cfg.put("username", username);
        }
        if (password != null) {
            cfg.put("password", password);
        }
        req.setTaskConfig(cfg);
        return req;
    }

    private void runJob(Long taskId, SyncPullRequestDto request) {
        boolean acquired = false;
        try {
            updateTask(taskId, t -> {
                t.setStatus("PENDING");
                t.setScanPhase("QUEUED");
            });
            scanSlots.acquire();
            acquired = true;
            execute(taskId, request);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            failTask(taskId, "扫描排队被中断", null);
        } catch (Exception e) {
            log.error("Sonar scan task {} failed", taskId, e);
            String msg = e instanceof ResponseStatusException rse && rse.getReason() != null
                    ? rse.getReason()
                    : (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            failTask(taskId, msg, null);
        } finally {
            credsByTask.remove(taskId);
            if (acquired) {
                scanSlots.release();
            }
        }
    }

    private void execute(Long taskId, SyncPullRequestDto request) throws Exception {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new IllegalStateException("scan task missing: " + taskId));
        if (task.getSonarProjectKey() == null || task.getSonarProjectKey().isBlank()) {
            Map<String, Object> cfg = request.getTaskConfig() == null ? Map.of() : request.getTaskConfig();
            String sonarKey = resolveSonarProjectKey(request, cfg);
            updateTask(taskId, t -> t.setSonarProjectKey(sonarKey));
            task.setSonarProjectKey(sonarKey);
        }
        ToolInstance instance = toolInstanceRepository.findByCode(task.getToolInstanceId())
                .orElseThrow(() -> new IllegalStateException("tool instance missing"));
        RepoCreds creds = credsByTask.getOrDefault(taskId, new RepoCreds(null, null));

        Path workspace = scannerPackageService.storageRoot()
                .resolve("workspaces")
                .resolve("task-" + taskId);
        Path sourceDir = workspace.resolve("src");
        Path logFile = workspace.resolve("scanner.log");

        updateTask(taskId, t -> {
            t.setStatus("RUNNING");
            t.setStartedAt(OffsetDateTime.now());
            t.setFinishedAt(null);
            t.setErrorMessage(null);
            t.setWorkspacePath(workspace.toString());
            t.setScanPhase("CLONE");
        });

        try {
            prepareCleanWorkspace(workspace, sourceDir);

            cloneRepo(task.getRepoType(), task.getRepoUrl(), task.getRepoBranch(), creds, sourceDir);

            updateTask(taskId, t -> t.setScanPhase("SCAN"));
            Path scannerHome = scannerPackageService.ensureScannerHome();
            // Sonar 展示名用系统模块编码+版本（ASCII），避免中文任务名经 API 编码后乱码
            String projectName = resolveSonarProjectName(task);
            try {
                sonarQubeAdapter.createRemoteProject(instance, task.getSonarProjectKey(), projectName);
            } catch (ResponseStatusException e) {
                log.warn("createRemoteProject skipped/failed: {}", e.getReason());
            }
            writeSonarProperties(sourceDir, instance, task.getSonarProjectKey(), projectName, task.getRepoBranch());
            String ceTaskId = runScanner(scannerHome, sourceDir, logFile);

            updateTask(taskId, t -> t.setScanPhase("WAIT_CE"));
            if (ceTaskId != null && !ceTaskId.isBlank()) {
                sonarQubeAdapter.waitForCeTask(instance, ceTaskId, ceTimeoutMs, 5_000L);
            } else {
                log.warn("task {} no ceTaskId parsed; wait briefly then ingest", taskId);
                Thread.sleep(15_000L);
            }

            updateTask(taskId, t -> t.setScanPhase("INGEST"));
            SyncPullRequestDto ingestReq = buildIngestRequest(request, task);
            SyncPullResponseDto ingest = discoverySyncService.pullIntoExistingTask(taskId, ingestReq);

            updateTask(taskId, t -> {
                t.setStatus("COMPLETED");
                t.setScanPhase("INGEST");
                t.setErrorMessage(null);
                t.setFinishedAt(OffsetDateTime.now());
            });
            log.info("Sonar scan task {} completed: inserted={} updated={}",
                    taskId, ingest.getInserted(), ingest.getUpdated());
        } catch (Exception e) {
            String msg = e instanceof ResponseStatusException rse && rse.getReason() != null
                    ? rse.getReason()
                    : (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            if (Files.isRegularFile(logFile)) {
                msg = msg + "；日志: " + logFile;
            }
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, msg, e);
        } finally {
            deleteRecursiveQuiet(workspace.resolve("src"));
            try {
                if (Files.isDirectory(workspace) && !Files.list(workspace).findAny().isPresent()) {
                    Files.deleteIfExists(workspace);
                }
            } catch (Exception ignored) {
            }
        }
    }

    private SyncPullRequestDto buildIngestRequest(SyncPullRequestDto original, ScanTask task) {
        SyncPullRequestDto req = new SyncPullRequestDto();
        req.setToolInstanceCode(task.getToolInstanceId());
        req.setTaskName(task.getName());
        req.setDefaultProjectAssetId(original.getDefaultProjectAssetId() != null
                ? original.getDefaultProjectAssetId() : task.getProjectAssetId());
        req.setDefaultAppSystemId(original.getDefaultAppSystemId() != null
                ? original.getDefaultAppSystemId() : task.getAppSystemId());
        req.setDefaultAppSubsystemId(original.getDefaultAppSubsystemId() != null
                ? original.getDefaultAppSubsystemId() : task.getAppSubsystemId());
        req.setDefaultAppSystemVersionId(task.getAppSystemVersionId());
        req.setDefaultAppSubsystemVersionId(task.getAppSubsystemVersionId());
        Map<String, Object> cfg = new LinkedHashMap<>();
        if (task.getSonarProjectKey() == null || task.getSonarProjectKey().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "sonarProjectKey required for ingest");
        }
        cfg.put("sonarProjectKey", task.getSonarProjectKey());
        cfg.put("projectKeys", List.of(task.getSonarProjectKey()));
        // Community 拉取默认分支结果，勿带 branch 过滤
        if (sendBranchName && task.getRepoBranch() != null && !task.getRepoBranch().isBlank()) {
            cfg.put("branch", task.getRepoBranch());
        }
        req.setTaskConfig(cfg);
        return req;
    }

    private void cloneRepo(String repoType, String repoUrl, String branch, RepoCreds creds, Path target) throws IOException, InterruptedException {
        RepoRef ref = splitRepoUrlAndBranch(repoUrl, branch);
        repoUrl = ref.url();
        branch = ref.branch();
        if ("SVN".equals(repoType)) {
            List<String> cmd = new ArrayList<>();
            cmd.add("svn");
            cmd.add("checkout");
            cmd.add("--non-interactive");
            cmd.add("--trust-server-cert-failures");
            cmd.add("unknown-ca,cn-mismatch,expired,not-yet-valid,other");
            if (creds.username != null && !creds.username.isBlank()) {
                cmd.add("--username");
                cmd.add(creds.username);
            }
            if (creds.password != null) {
                cmd.add("--password");
                cmd.add(creds.password);
            }
            String url = repoUrl;
            if (branch != null && !branch.isBlank() && !url.contains(branch)
                    && !url.matches(".*/(trunk|branches|tags)(/.*)?$")) {
                // 若用户只给根路径且填了分支，尝试 branches/{branch}
                if (!url.endsWith("/")) {
                    url = url + "/";
                }
                url = url + "branches/" + branch;
            }
            cmd.add(url);
            cmd.add(target.toAbsolutePath().toString());
            runProcess(cmd, target.getParent(), "SVN checkout", 30 * 60_000L);
            return;
        }

        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        cmd.add("clone");
        cmd.add("--depth");
        cmd.add("1");
        if (branch != null && !branch.isBlank()) {
            cmd.add("--branch");
            cmd.add(branch);
        }
        cmd.add(embedGitCreds(repoUrl, creds));
        cmd.add(target.toAbsolutePath().toString());
        runProcess(cmd, target.getParent(), "Git clone", 30 * 60_000L);
    }

    private void probeRepo(String repoType, String repoUrl, String branch, RepoCreds creds)
            throws IOException, InterruptedException {
        RepoRef ref = splitRepoUrlAndBranch(repoUrl, branch != null ? branch : "main");
        repoUrl = ref.url();
        if ("SVN".equals(repoType)) {
            List<String> cmd = new ArrayList<>();
            cmd.add("svn");
            cmd.add("info");
            cmd.add("--non-interactive");
            cmd.add("--trust-server-cert-failures");
            cmd.add("unknown-ca,cn-mismatch,expired,not-yet-valid,other");
            if (creds.username() != null && !creds.username().isBlank()) {
                cmd.add("--username");
                cmd.add(creds.username());
            }
            if (creds.password() != null) {
                cmd.add("--password");
                cmd.add(creds.password());
            }
            cmd.add(repoUrl);
            runProcess(cmd, null, "SVN 连通性测试", 20_000L);
            return;
        }
        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        cmd.add("ls-remote");
        cmd.add("--heads");
        cmd.add(embedGitCreds(repoUrl, creds));
        if (branch != null && !branch.isBlank()) {
            cmd.add(branch);
        }
        runProcess(cmd, null, "Git 连通性测试", 20_000L);
    }

    private static String embedGitCreds(String repoUrl, RepoCreds creds) {
        if (creds == null || creds.username == null || creds.username.isBlank()) {
            return repoUrl;
        }
        try {
            java.net.URI uri = java.net.URI.create(repoUrl);
            String scheme = uri.getScheme();
            if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
                return repoUrl;
            }
            String user = java.net.URLEncoder.encode(creds.username, StandardCharsets.UTF_8);
            String pass = creds.password == null ? "" : java.net.URLEncoder.encode(creds.password, StandardCharsets.UTF_8);
            String auth = user + ":" + pass;
            String host = uri.getHost();
            int port = uri.getPort();
            String authority = port > 0 ? host + ":" + port : host;
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            String q = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
            return scheme + "://" + auth + "@" + authority + path + q;
        } catch (Exception e) {
            return repoUrl;
        }
    }

    private void writeSonarProperties(Path sourceDir, ToolInstance instance, String projectKey, String projectName, String branch)
            throws IOException {
        if (projectKey == null || projectKey.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "缺少 Sonar 项目 Key，无法开始扫描");
        }
        String baseUrl = instance.getBaseUrl() == null ? "" : instance.getBaseUrl().trim().replaceAll("/+$", "");
        String token = tokenOf(instance);
        StringBuilder sb = new StringBuilder();
        sb.append("sonar.projectKey=").append(escapeProp(projectKey)).append('\n');
        sb.append("sonar.projectName=").append(escapeProp(projectName)).append('\n');
        sb.append("sonar.sources=.\n");
        sb.append("sonar.sourceEncoding=UTF-8\n");
        sb.append("sonar.host.url=").append(escapeProp(baseUrl)).append('\n');
        if (token != null) {
            sb.append("sonar.token=").append(escapeProp(token)).append('\n');
        }
        // Community Edition 不支持分支分析；仅 Developer+ 且显式开启时写入
        if (sendBranchName && branch != null && !branch.isBlank()) {
            sb.append("sonar.branch.name=").append(escapeProp(branch)).append('\n');
        }
        // Java 分析需要 class；未编译时用占位目录，避免 Scanner 直接失败
        String javaBinaries = resolveJavaBinaries(sourceDir);
        if (javaBinaries != null) {
            sb.append("sonar.java.binaries=").append(escapeProp(javaBinaries)).append('\n');
        }
        sb.append("sonar.exclusions=")
                .append("**/node_modules/**,**/.git/**,**/.svn/**,**/executables/**,")
                .append("**/*.jar,**/*.war,**/*.ear,**/*.min.js\n");
        Files.writeString(sourceDir.resolve("sonar-project.properties"), sb.toString(), StandardCharsets.UTF_8);
    }

    /**
     * 探测已有编译输出；若仅有 .java 源码则创建空目录作为 sonar.java.binaries。
     */
    private static String resolveJavaBinaries(Path sourceDir) throws IOException {
        List<String> found = new ArrayList<>();
        String[] candidates = {
                "target/classes",
                "build/classes/java/main",
                "build/classes",
                "out/production/classes",
                "bin"
        };
        for (String c : candidates) {
            if (Files.isDirectory(sourceDir.resolve(c))) {
                found.add(c);
            }
        }
        try (var stream = Files.list(sourceDir)) {
            for (Path child : (Iterable<Path>) stream::iterator) {
                if (!Files.isDirectory(child)) {
                    continue;
                }
                Path moduleClasses = child.resolve("target/classes");
                if (Files.isDirectory(moduleClasses)) {
                    found.add(sourceDir.relativize(moduleClasses).toString().replace('\\', '/'));
                }
            }
        }
        if (!found.isEmpty()) {
            return String.join(",", found);
        }
        if (!hasJavaSources(sourceDir)) {
            return null;
        }
        Path placeholder = sourceDir.resolve(".sonar-java-binaries");
        Files.createDirectories(placeholder);
        return ".sonar-java-binaries";
    }

    private static boolean hasJavaSources(Path sourceDir) throws IOException {
        try (var walk = Files.walk(sourceDir, 12)) {
            return walk
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".java"))
                    .anyMatch(p -> {
                        String rel = sourceDir.relativize(p).toString().replace('\\', '/');
                        return !rel.contains("/node_modules/")
                                && !rel.contains("/.git/")
                                && !rel.contains("/target/")
                                && !rel.contains("/build/");
                    });
        }
    }

    private String runScanner(Path scannerHome, Path sourceDir, Path logFile) throws IOException, InterruptedException {
        boolean win = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        Path bin = scannerHome.resolve("bin").resolve(win ? "sonar-scanner.bat" : "sonar-scanner");
        if (!Files.isRegularFile(bin)) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "找不到 sonar-scanner 可执行文件: " + bin);
        }
        List<String> cmd = new ArrayList<>();
        if (win) {
            cmd.add("cmd.exe");
            cmd.add("/c");
            cmd.add(bin.toAbsolutePath().toString());
        } else {
            cmd.add(bin.toAbsolutePath().toString());
        }
        cmd.add("-Dsonar.projectBaseDir=" + sourceDir.toAbsolutePath());
        Files.createDirectories(logFile.getParent());
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(sourceDir.toFile());
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        // 避免继承平台 JAVA_TOOL_OPTIONS 干扰 Scanner 自带 JRE
        env.remove("JAVA_TOOL_OPTIONS");
        if (!win) {
            String path = env.getOrDefault("PATH", "");
            if (!path.contains("/usr/bin")) {
                env.put("PATH", "/usr/local/bin:/usr/bin:/bin" + (path.isBlank() ? "" : ":" + path));
            }
        }
        long started = System.nanoTime();
        Process p = pb.start();
        StringBuilder logBuf = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                logBuf.append(line).append('\n');
            }
        }
        int code = p.waitFor();
        long elapsed = (System.nanoTime() - started) / 1_000_000L;
        toolExchangeLogger.command("sonar-scanner", cmd, code, logBuf.toString(), elapsed,
                code == 0 ? null : "sonar-scanner 退出码 " + code);
        Files.writeString(logFile, logBuf.toString(), StandardCharsets.UTF_8);
        String ceTaskId = parseCeTaskId(logBuf.toString());
        if (code != 0) {
            String raw = logBuf.toString();
            String tail = raw.length() > 2000 ? raw.substring(raw.length() - 2000) : raw;
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, scannerFailureMessage(code, raw, tail));
        }
        return ceTaskId;
    }

    private static String scannerFailureMessage(int code, String raw, String tail) {
        String t = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        if (t.contains("cannot run program \"node\"") || t.contains("is node.js available")) {
            return "分析脚本需要 Node.js，当前安装里没有 node";
        }
        if (t.contains("cannot run program \"git\"") || t.contains("本机未找到 git")) {
            return "当前安装里没有 Git，无法克隆仓库";
        }
        if (t.contains("you must define the following mandatory properties: sonar.projectkey")) {
            return "缺少 Sonar 项目键，无法开始扫描";
        }
        if (t.contains("permission denied") && t.contains("sonar-scanner")) {
            return "扫描器没有执行权限";
        }
        return "sonar-scanner 退出码 " + code + ": " + tail;
    }

    static String parseCeTaskId(String log) {
        if (log == null) {
            return null;
        }
        Matcher m1 = CE_TASK_ID.matcher(log);
        if (m1.find()) {
            return m1.group(1);
        }
        Matcher m2 = CE_TASK_URL.matcher(log);
        if (m2.find()) {
            return m2.group(1);
        }
        return null;
    }

    private void runProcess(List<String> cmd, Path workDir, String label, long timeoutMs)
            throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (workDir != null) {
            Files.createDirectories(workDir);
            pb.directory(workDir.toFile());
        }
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        env.put("GIT_TERMINAL_PROMPT", "0");
        env.put("GCM_INTERACTIVE", "never");
        Process p;
        try {
            p = pb.start();
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    friendlyVcsError(label, e.getMessage() == null ? "" : e.getMessage()), e);
        }
        StringBuilder out = new StringBuilder();
        Thread gobbler = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (out.length() < 50_000) {
                        out.append(line).append('\n');
                    }
                }
            } catch (IOException ignored) {
            }
        }, "proc-" + label);
        gobbler.setDaemon(true);
        gobbler.start();
        boolean finished = p.waitFor(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
        if (!finished) {
            p.destroyForcibly();
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, friendlyVcsTimeout(label));
        }
        gobbler.join(5_000L);
        if (p.exitValue() != 0) {
            String msg = out.length() > 1500 ? out.substring(out.length() - 1500) : out.toString();
            msg = msg.replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@");
            throw new ResponseStatusException(vcsStatus(msg), friendlyVcsError(label, msg));
        }
    }

    private static HttpStatus vcsStatus(String raw) {
        String t = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        if (isAuthFailure(t)) {
            return HttpStatus.BAD_REQUEST;
        }
        return HttpStatus.BAD_GATEWAY;
    }

    private static boolean isAuthFailure(String t) {
        return t.contains("authentication failed")
                || t.contains("auth required")
                || t.contains("authorization failed")
                || t.contains("invalid credentials")
                || t.contains("401")
                || t.contains("e170001")
                || t.contains("access denied");
    }

    private static String friendlyVcsTimeout(String label) {
        if (label != null && label.contains("连通")) {
            return "连接仓库超时，请确认地址、端口正确，以及 Git/SVN 服务已启动";
        }
        return label + "超时，请稍后重试";
    }

    private static String friendlyVcsError(String label, String raw) {
        String t = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        String kind = (label != null && label.toUpperCase(Locale.ROOT).contains("SVN")) ? "SVN" : "Git";
        if (isAuthFailure(t)) {
            return kind + " 账号或密码不正确，请核对后重试";
        }
        if (t.contains("could not resolve host") || t.contains("name or service not known")
                || t.contains("nodename nor servname")) {
            return "仓库地址无法解析，请检查主机名是否正确";
        }
        if (t.contains("connection refused") || t.contains("failed to connect") || t.contains("couldn't connect")
                || t.contains("connection reset") || t.contains("e170013") || t.contains("no connection could be made")) {
            return "无法连上仓库服务，请确认地址、端口，以及 Git/SVN 服务是否已启动";
        }
        if (t.contains("couldn't find remote ref") || t.contains("remote ref does not exist")) {
            return "找不到指定分支，请检查分支名称";
        }
        if (t.contains("repository not found") || t.contains("does not appear to be a git repository")
                || t.contains("not a git repository")) {
            return "仓库不存在，或当前账号没有访问权限";
        }
        if (t.contains("cannot run program") || t.contains("is not recognized")
                || (t.contains("not found") && (t.contains("git") || t.contains("svn")))) {
            return "本机未找到 " + kind + " 命令行，无法访问仓库";
        }
        if (t.contains("timed out") || t.contains("timeout") || t.contains("超时")) {
            return friendlyVcsTimeout(label);
        }
        String brief = raw == null ? "" : raw.trim().replaceAll("\\s+", " ");
        if (brief.length() > 80) {
            brief = brief.substring(0, 80) + "…";
        }
        if (brief.isBlank()) {
            return kind + " 仓库无法连通，请检查地址和账号密码";
        }
        return kind + " 仓库无法连通：" + brief;
    }

    private String resolveSonarProjectKey(SyncPullRequestDto request, Map<String, Object> cfg) {
        String explicit = firstNonBlank(str(cfg.get("sonarProjectKey")), str(cfg.get("projectKey")));
        if (explicit != null) {
            return sanitizeKey(explicit);
        }
        String base = null;
        if (request.getDefaultAppSubsystemId() != null) {
            base = appSubsystemRepository.findById(request.getDefaultAppSubsystemId())
                    .map(AppSubsystem::getCode)
                    .orElse(null);
        }
        if (base == null && request.getDefaultAppSystemId() != null) {
            base = appSystemRepository.findById(request.getDefaultAppSystemId())
                    .map(AppSystem::getCode)
                    .orElse(null);
        }
        if (base == null) {
            base = "scan-" + System.currentTimeMillis();
        }
        String version = null;
        if (request.getDefaultAppSubsystemId() != null) {
            var v = assetVersionService.resolveSubsystemVersion(
                    request.getDefaultAppSubsystemId(), request.getDefaultAppSubsystemVersionId());
            if (v != null) {
                version = v.getVersion();
            }
        }
        if (version == null && request.getDefaultAppSystemId() != null) {
            var v = assetVersionService.resolveSystemVersion(
                    request.getDefaultAppSystemId(), request.getDefaultAppSystemVersionId());
            if (v != null) {
                version = v.getVersion();
            }
        }
        String key = version != null && !version.isBlank() ? base + ":" + version : base;
        return sanitizeKey(key);
    }

    /**
     * Sonar 项目展示名：系统模块编码 + 版本（与 projectKey 一致），不用中文任务名，避免乱码。
     */
    private String resolveSonarProjectName(ScanTask task) {
        if (task.getSonarProjectKey() != null && !task.getSonarProjectKey().isBlank()) {
            return task.getSonarProjectKey().trim();
        }
        String code = null;
        if (task.getAppSubsystemId() != null) {
            code = appSubsystemRepository.findById(task.getAppSubsystemId())
                    .map(AppSubsystem::getCode)
                    .orElse(null);
        }
        String version = firstNonBlank(task.getAppSubsystemVersion(), task.getAppSystemVersion());
        if (code != null && version != null) {
            return sanitizeKey(code + ":" + version);
        }
        if (code != null) {
            return sanitizeKey(code);
        }
        return firstNonBlank(task.getName(), "scan-project");
    }

    private void applyScope(ScanTask task, SyncPullRequestDto request) {
        if (request.getDefaultProjectAssetId() != null) {
            task.setProjectAssetId(request.getDefaultProjectAssetId());
        }
        if (request.getDefaultAppSystemId() != null) {
            task.setAppSystemId(request.getDefaultAppSystemId());
            var sv = assetVersionService.resolveSystemVersion(
                    request.getDefaultAppSystemId(), request.getDefaultAppSystemVersionId());
            if (sv != null) {
                task.setAppSystemVersionId(sv.getId());
                task.setAppSystemVersion(sv.getVersion());
            }
        }
        if (request.getDefaultAppSubsystemId() != null) {
            task.setAppSubsystemId(request.getDefaultAppSubsystemId());
            var ssv = assetVersionService.resolveSubsystemVersion(
                    request.getDefaultAppSubsystemId(), request.getDefaultAppSubsystemVersionId());
            if (ssv != null) {
                task.setAppSubsystemVersionId(ssv.getId());
                task.setAppSubsystemVersion(ssv.getVersion());
            }
        }
    }

    private void updateTask(Long taskId, java.util.function.Consumer<ScanTask> mutator) {
        tx.executeWithoutResult(status -> scanTaskRepository.findById(taskId).ifPresent(t -> {
            mutator.accept(t);
            scanTaskRepository.save(t);
        }));
    }

    private void failTask(Long taskId, String message, String workspacePath) {
        String msg = message == null ? "unknown error" : message;
        if (msg.length() > 4000) {
            msg = msg.substring(0, 4000);
        }
        final String errorMsg = msg;
        tx.executeWithoutResult(status -> scanTaskRepository.findById(taskId).ifPresent(t -> {
            t.setStatus("FAILED");
            t.setErrorMessage(errorMsg);
            t.setFinishedAt(OffsetDateTime.now());
            if (workspacePath != null) {
                t.setWorkspacePath(workspacePath);
            }
            scanTaskRepository.save(t);
        }));
    }

    private static String normalizeRepoType(String typed, String url) {
        if (typed != null) {
            String u = typed.trim().toUpperCase(Locale.ROOT);
            if (u.startsWith("SVN")) {
                return "SVN";
            }
            if (u.startsWith("GIT")) {
                return "GIT";
            }
        }
        String lower = url == null ? "" : url.toLowerCase(Locale.ROOT);
        if (lower.contains("svn") || lower.startsWith("svn://")) {
            return "SVN";
        }
        return "GIT";
    }

    private static String sanitizeKey(String key) {
        String k = key.trim().replaceAll("[^a-zA-Z0-9_:.-]", "_");
        if (k.length() > 200) {
            k = k.substring(0, 200);
        }
        return k.isBlank() ? "scan-project" : k;
    }

    private static RepoCreds resolveRepoCreds(ToolInstance instance, String username, String password) {
        String user = isBlankOrMasked(username)
                ? authStr(instance, "repoUsername", "repoUser")
                : username;
        String pass = isBlankOrMasked(password)
                ? authStr(instance, "repoPassword")
                : password;
        return new RepoCreds(user, pass);
    }

    private static boolean isBlankOrMasked(String v) {
        return v == null || v.isBlank() || "******".equals(v);
    }

    private static String authStr(ToolInstance instance, String... keys) {
        if (instance == null || instance.getAuthConfig() == null) {
            return null;
        }
        Map<String, Object> auth = instance.getAuthConfig();
        for (String k : keys) {
            String s = str(auth.get(k));
            if (s != null && !"******".equals(s)) {
                return s;
            }
        }
        return null;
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

    private static String escapeProp(String v) {
        return v == null ? "" : v.replace("\\", "\\\\").replace("\n", " ");
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) {
            return null;
        }
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    /**
     * 兼容误粘贴「仓库地址 @ 分支」展示串（详情页拼接格式）。
     * 例：{@code D:/path/repo.git @ main} → url=repo.git, branch=main
     */
    private static RepoRef splitRepoUrlAndBranch(String repoUrl, String defaultBranch) {
        String url = repoUrl == null ? "" : repoUrl.trim();
        String branch = defaultBranch == null || defaultBranch.isBlank() ? "main" : defaultBranch.trim();
        // 展示串：path @ branch（分支名不含空格）
        int at = url.lastIndexOf(" @ ");
        if (at > 0) {
            String maybeBranch = url.substring(at + 3).trim();
            if (!maybeBranch.isEmpty() && !maybeBranch.contains("/") && !maybeBranch.contains("\\")
                    && maybeBranch.matches("[A-Za-z0-9._/-]+")) {
                url = url.substring(0, at).trim();
                branch = maybeBranch;
            }
        }
        // 统一本地路径：去掉 file:/// 前缀也可保留；Windows 路径正斜杠可用
        if (url.startsWith("file:///")) {
            // git clone 对 file:///D:/... 与 D:/... 均可；保留原样
        } else if (url.matches("^[A-Za-z]:\\\\.*") || url.matches("^[A-Za-z]:/.*")) {
            // local path OK
        }
        if (url.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仓库地址不能为空");
        }
        return new RepoRef(url, branch);
    }

    private record RepoRef(String url, String branch) {
    }

    private static void prepareCleanWorkspace(Path workspace, Path sourceDir) throws IOException {
        // 重跑时工作区常有残留；先整目录清理，再只建父目录，勿预建 src（git clone 要求目标路径不存在）
        for (int i = 0; i < 5; i++) {
            deleteRecursiveQuiet(workspace);
            if (!Files.exists(sourceDir) && (!Files.exists(workspace) || isDirEmpty(workspace))) {
                break;
            }
            try {
                Thread.sleep(200L * (i + 1));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        if (Files.exists(sourceDir)) {
            deleteRecursiveQuiet(sourceDir);
        }
        if (Files.exists(sourceDir)) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR,
                    "无法清理工作区目录（可能被占用）: " + sourceDir);
        }
        Files.createDirectories(workspace);
    }

    private static boolean isDirEmpty(Path dir) {
        if (!Files.isDirectory(dir)) {
            return true;
        }
        try (var s = Files.list(dir)) {
            return s.findAny().isEmpty();
        } catch (IOException e) {
            return false;
        }
    }

    private static void deleteRecursiveQuiet(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // Windows 偶发占用：稍后重试
                    p.toFile().delete();
                }
            });
        } catch (IOException ignored) {
        }
    }

    private record RepoCreds(String username, String password) {
    }
}
