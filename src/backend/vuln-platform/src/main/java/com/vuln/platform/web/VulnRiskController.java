package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.VulnRiskService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/vuln-risk")
@RequiredArgsConstructor
public class VulnRiskController {

    private final VulnRiskService vulnRiskService;
    private final CurrentUserResolver currentUserResolver;

    @PostMapping("/query")
    public Map<String, Object> query(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return vulnRiskService.query(body, user);
    }

    @PostMapping("/export")
    public Map<String, Object> export(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return vulnRiskService.export(body, user);
    }
}
