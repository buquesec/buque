package com.vuln.platform.web.dto;

import lombok.Getter;
import lombok.Setter;

import java.util.List;
import java.util.Map;

@Getter
@Setter
public class SyncPullRequestDto {
    private String toolInstanceCode;
    private String taskName;
    private Long defaultProjectAssetId;
    private Long defaultAppSystemId;
    private Long defaultAppSubsystemId;
    /** 可选：关联应用系统版本；不传则取最新版本 */
    private Long defaultAppSystemVersionId;
    /** 可选：关联系统模块版本；不传则取最新版本 */
    private Long defaultAppSubsystemVersionId;
    /**
     * 任务级工具配置（覆盖实例默认值），常用键：
     * repoType(GIT/SVN)、repositoryUrl、branch、username、password、sonarProjectKey
     */
    private Map<String, Object> taskConfig;
    /** Optional raw payloads for adapters that do not call remote APIs yet. */
    private List<Map<String, Object>> payloads;
}
