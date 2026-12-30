package com.vuln.platform.web;

import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.service.OpenQueryAuthService;
import com.vuln.platform.service.OpenQueryService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/open")
@RequiredArgsConstructor
public class OpenQueryController {

    private final OpenQueryAuthService openQueryAuthService;
    private final OpenQueryService openQueryService;

    @GetMapping("/projects/{projectCode}/vulnerabilities")
    public Page<Vulnerability> byProject(
            @PathVariable String projectCode,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size,
            HttpServletRequest request) {
        OpenQueryAuthService.QueryPrincipal principal = openQueryAuthService.requireKey(request);
        return openQueryService.listByProject(
                principal, projectCode, OpenQueryService.requirePage(page), OpenQueryService.requireSize(size));
    }

    @GetMapping("/app-systems/{appSystemCode}/vulnerabilities")
    public Page<Vulnerability> byAppSystem(
            @PathVariable String appSystemCode,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size,
            HttpServletRequest request) {
        OpenQueryAuthService.QueryPrincipal principal = openQueryAuthService.requireKey(request);
        return openQueryService.listByAppSystem(
                principal, appSystemCode, OpenQueryService.requirePage(page), OpenQueryService.requireSize(size));
    }

    @GetMapping("/app-subsystems/{subsystemCode}/vulnerabilities")
    public Page<Vulnerability> bySubsystem(
            @PathVariable String subsystemCode,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size,
            HttpServletRequest request) {
        OpenQueryAuthService.QueryPrincipal principal = openQueryAuthService.requireKey(request);
        return openQueryService.listBySubsystem(
                principal, subsystemCode, OpenQueryService.requirePage(page), OpenQueryService.requireSize(size));
    }

    @GetMapping("/vulnerabilities/{vulnNo}")
    public Vulnerability detail(@PathVariable String vulnNo, HttpServletRequest request) {
        OpenQueryAuthService.QueryPrincipal principal = openQueryAuthService.requireKey(request);
        return openQueryService.detail(principal, vulnNo);
    }
}
