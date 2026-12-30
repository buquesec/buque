package com.vuln.platform.service;

import com.vuln.platform.domain.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OpenQueryMembershipTest {

    @Test
    void appSystemIncludesSubsystemVulns() {
        Vulnerability onSystem = vuln(10L, 10L, null, null);
        Vulnerability onModule = vuln(11L, null, 101L, null);
        Vulnerability other = vuln(12L, 20L, 201L, null);
        Set<Long> modules = Set.of(101L, 102L);

        assertTrue(OpenQueryMembership.belongsToAppSystem(onSystem, 10L, modules));
        assertTrue(OpenQueryMembership.belongsToAppSystem(onModule, 10L, modules));
        assertFalse(OpenQueryMembership.belongsToAppSystem(other, 10L, modules));
    }

    @Test
    void projectIncludesEmptyProjectHanging() {
        Set<Long> linkedSystems = Set.of(10L);
        Vulnerability recorded = vuln(1L, 10L, null, 7L);
        Vulnerability hangingBySystem = vuln(2L, 10L, null, null);
        Vulnerability hangingByModule = vuln(3L, null, 101L, null);
        Vulnerability otherProject = vuln(4L, 10L, null, 8L);
        Vulnerability emptyAlone = vuln(5L, null, null, null);

        assertTrue(OpenQueryMembership.belongsToProject(recorded, 7L, linkedSystems, null));
        assertTrue(OpenQueryMembership.belongsToProject(hangingBySystem, 7L, linkedSystems, null));
        assertTrue(OpenQueryMembership.belongsToProject(hangingByModule, 7L, linkedSystems, 10L));
        assertFalse(OpenQueryMembership.belongsToProject(otherProject, 7L, linkedSystems, null));
        assertFalse(OpenQueryMembership.belongsToProject(emptyAlone, 7L, linkedSystems, null));
    }

    private static Vulnerability vuln(Long id, Long systemId, Long subsystemId, Long projectId) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        v.setAppSystemId(systemId);
        v.setAppSubsystemId(subsystemId);
        v.setProjectAssetId(projectId);
        return v;
    }
}
