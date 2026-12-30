package com.vuln.platform.service;

import com.vuln.platform.domain.Vulnerability;

import java.util.Set;

/**
 * 开放查询的项目 / 应用系统 / 模块归属。和列表页展示的项目挂接口径一致。
 */
public final class OpenQueryMembership {

    private OpenQueryMembership() {
    }

    /** 该系统本身，以及挂在其下系统模块上的漏洞。 */
    public static boolean belongsToAppSystem(Vulnerability vuln, Long appSystemId, Set<Long> subsystemIds) {
        if (vuln == null || appSystemId == null) {
            return false;
        }
        if (appSystemId.equals(vuln.getAppSystemId())) {
            return true;
        }
        return vuln.getAppSubsystemId() != null
                && subsystemIds != null
                && subsystemIds.contains(vuln.getAppSubsystemId());
    }

    public static boolean belongsToSubsystem(Vulnerability vuln, Long subsystemId) {
        return vuln != null && subsystemId != null && subsystemId.equals(vuln.getAppSubsystemId());
    }

    /**
     * 已记下本项目的进本项目。项目为空时，才用应用系统（或模块所属系统）是否挂在本项目下判断。
     * 漏洞已记下别的项目时，即使系统也挂在本项目下，也不进本项目。
     */
    public static boolean belongsToProject(Vulnerability vuln, Long projectId,
                                           Set<Long> linkedSystemIds, Long subsystemParentSystemId) {
        if (vuln == null || projectId == null) {
            return false;
        }
        if (projectId.equals(vuln.getProjectAssetId())) {
            return true;
        }
        if (vuln.getProjectAssetId() != null) {
            return false;
        }
        Long systemId = vuln.getAppSystemId();
        if (systemId == null) {
            systemId = subsystemParentSystemId;
        }
        return systemId != null && linkedSystemIds != null && linkedSystemIds.contains(systemId);
    }
}
