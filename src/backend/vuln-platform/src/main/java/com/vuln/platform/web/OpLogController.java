package com.vuln.platform.web;

import com.vuln.platform.domain.OpLog;
import com.vuln.platform.service.OpLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system/op-logs")
@RequiredArgsConstructor
public class OpLogController {

    private final OpLogService opLogService;

    @GetMapping
    public Page<OpLog> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String level,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) OffsetDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) OffsetDateTime to) {
        return opLogService.search(
                category,
                level,
                action,
                keyword,
                from,
                to,
                PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")));
    }

    @GetMapping("/meta")
    public Map<String, Object> meta() {
        return Map.of(
                "categories", List.of(
                        Map.of("value", "AUTH", "label", "认证登录"),
                        Map.of("value", "ORG", "label", "组织架构"),
                        Map.of("value", "USER", "label", "人员账号"),
                        Map.of("value", "ROLE", "label", "角色权限"),
                        Map.of("value", "VULN", "label", "漏洞处置"),
                        Map.of("value", "ASSET", "label", "资产变更"),
                        Map.of("value", "SYSTEM", "label", "系统其他")),
                "levels", List.of(
                        Map.of("value", "INFO", "label", "信息"),
                        Map.of("value", "WARN", "label", "警告"),
                        Map.of("value", "ERROR", "label", "错误"),
                        Map.of("value", "CRITICAL", "label", "严重")));
    }
}
