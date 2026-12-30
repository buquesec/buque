package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.WorkOrderTimingService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/work-orders/timing")
@RequiredArgsConstructor
public class WorkOrderTimingController {

    private final WorkOrderTimingService workOrderTimingService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;

    @GetMapping
    public Map<String, Object> screen(@RequestParam(defaultValue = "30d") String range, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(user, "vuln.todo", "vuln.workorder");
        return workOrderTimingService.screen(user, range);
    }
}
