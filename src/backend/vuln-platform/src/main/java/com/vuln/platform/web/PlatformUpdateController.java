package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.PlatformUpdateService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/system/updates")
@RequiredArgsConstructor
public class PlatformUpdateController {

    private final PlatformUpdateService platformUpdateService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;
    private final OpLogService opLogService;

    @GetMapping
    public Map<String, Object> overview(HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.update");
        return platformUpdateService.overview();
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> upload(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.update.upload");
        Map<String, Object> saved = platformUpdateService.upload(file, op);
        opLogService.info(OpLogService.CAT_SYSTEM, "UPDATE_UPLOAD", "上传平台更新包",
                "id=" + saved.get("id") + ", file=" + saved.get("originalFilename")
                        + ", to=" + saved.get("toVersion") + ", sha256=" + saved.get("sha256"),
                op, request);
        return saved;
    }

    @PostMapping("/{id}/apply")
    public Map<String, Object> apply(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.update.apply");
        Map<String, Object> result = platformUpdateService.apply(id, op);
        opLogService.warn(OpLogService.CAT_SYSTEM, "UPDATE_APPLY", "应用平台更新包",
                "id=" + id + ", to=" + result.get("toVersion")
                        + ", launched=" + result.get("launched"),
                op, request);
        return result;
    }
}
