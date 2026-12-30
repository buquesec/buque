package com.vuln.platform.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OpenQueryPathsTest {

    @Test
    void onlyFourGetPathsAreOpenQuery() {
        assertTrue(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/projects/P1/vulnerabilities"));
        assertTrue(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/app-systems/S1/vulnerabilities"));
        assertTrue(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/app-subsystems/M1/vulnerabilities"));
        assertTrue(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/vulnerabilities/VUL-1"));
        assertFalse(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/vulnerabilities/batch"));
        assertFalse(OpenQueryPaths.isOpenQueryGet("POST", "/api/v1/open/vulnerabilities/batch"));
        assertFalse(OpenQueryPaths.isOpenQueryGet("GET", "/api/v1/open/gate/check"));
        assertFalse(OpenQueryPaths.isOpenQueryGet("POST", "/api/v1/open/projects/P1/vulnerabilities"));
    }
}
