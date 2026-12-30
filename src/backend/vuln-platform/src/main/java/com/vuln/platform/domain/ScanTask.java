package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import com.vuln.platform.util.BizNos;

import java.time.OffsetDateTime;
import java.util.List;

@Getter
@Setter
@Entity
@Table(name = "scan_task")
public class ScanTask {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 业务编号，如 TSK-20261029-00000019。主键仍是 id。 */
    @Column(name = "task_no", nullable = false, length = 32, unique = true)
    private String taskNo;

    @Column(nullable = false)
    private String name;

    @Column(name = "tool_instance_id", length = 64)
    private String toolInstanceId;

    @Column(nullable = false, length = 32)
    private String status;

    /** 异常原因（status=FAILED 时） */
    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    /** 任务创建人 */
    @Column(name = "created_by")
    private Long createdBy;

    /** 最后处理人（编辑 / 重新执行 / 拉取同步） */
    @Column(name = "last_handled_by")
    private Long lastHandledBy;

    @Column(name = "last_handled_at")
    private OffsetDateTime lastHandledAt;

    public void markHandledBy(Long userId) {
        if (userId == null) {
            return;
        }
        this.lastHandledBy = userId;
        this.lastHandledAt = OffsetDateTime.now();
    }

    @Column(name = "project_asset_id")
    private Long projectAssetId;

    @Column(name = "app_system_id")
    private Long appSystemId;

    @Column(name = "app_subsystem_id")
    private Long appSubsystemId;

    @Column(name = "app_system_version_id")
    private Long appSystemVersionId;

    /** 任务创建时快照的系统版本号 */
    @Column(name = "app_system_version", length = 64)
    private String appSystemVersion;

    @Column(name = "app_subsystem_version_id")
    private Long appSubsystemVersionId;

    /** 任务创建时快照的系统模块版本号 */
    @Column(name = "app_subsystem_version", length = 64)
    private String appSubsystemVersion;

    /** GIT / SVN */
    @Column(name = "repo_type", length = 16)
    private String repoType;

    @Column(name = "repo_url", length = 1024)
    private String repoUrl;

    @Column(name = "repo_branch", length = 256)
    private String repoBranch;

    @Column(name = "repo_username", length = 256)
    private String repoUsername;

    @Column(name = "repo_password", length = 512)
    private String repoPassword;

    @Column(name = "sonar_project_key", length = 256)
    private String sonarProjectKey;

    /** CLONE / SCAN / WAIT_CE / INGEST */
    @Column(name = "scan_phase", length = 32)
    private String scanPhase;

    @Column(name = "workspace_path", length = 1024)
    private String workspacePath;

    @Column(name = "started_at")
    private OffsetDateTime startedAt;

    @Column(name = "finished_at")
    private OffsetDateTime finishedAt;

    @Column(name = "gate_result", length = 16)
    private String gateResult;

    @Column(name = "gate_policy_id")
    private Long gatePolicyId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "gate_policy_ids", columnDefinition = "jsonb")
    private List<Long> gatePolicyIds;

    @Column(name = "gate_reason", length = 2048)
    private String gateReason;

    @Column(name = "gate_hit_count")
    private Integer gateHitCount;

    @Column(name = "gate_evaluated_at")
    private OffsetDateTime gateEvaluatedAt;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @PostPersist
    void assignTaskNo() {
        if ((taskNo == null || taskNo.isBlank()) && id != null) {
            taskNo = BizNos.taskNo(id, createdAt);
        }
    }
}
