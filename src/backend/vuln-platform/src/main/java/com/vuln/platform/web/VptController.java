package com.vuln.platform.web;

import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.VptModelService;
import com.vuln.platform.service.VptService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/vpt")
@RequiredArgsConstructor
public class VptController {

    private final VptService vptService;
    private final VptModelService vptModelService;
    private final MenuPermissionService menuPermissionService;
    private final CurrentUserResolver currentUserResolver;

    @GetMapping("/model")
    public Map<String, Object> model(HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request),
                "system.vuln-config", "system.vuln-config.dedupRule");
        return vptModelService.view();
    }

    @PutMapping("/model")
    public Map<String, Object> updateModel(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "system.vuln-config.dedupRule");
        Map<String, Object> saved = vptModelService.update(body);
        try {
            saved.put("run", vptService.submit("ALL", null));
            saved.put("message", "已保存，已开始全量重算");
        } catch (ResponseStatusException ex) {
            if (ex.getStatusCode().value() != 409) {
                throw ex;
            }
            saved.put("message", "已保存。当前已有计算在进行，完成后请再手动重算一次");
        }
        return saved;
    }

    @PostMapping("/recalculate")
    public Map<String, Object> recalculate(@RequestBody RecalcBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "vuln.list");
        Long id = body.getId();
        if (id == null && body.getCode() != null && !body.getCode().isBlank()) {
            id = vptService.resolveCode(body.getScope(), body.getCode());
        }
        return vptService.submit(body.getScope(), id);
    }

    @PostMapping("/feeds/epss")
    public Map<String, Object> uploadEpss(@RequestParam("file") MultipartFile file, HttpServletRequest request) throws Exception {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "system.vuln-config.dedupRule");
        if (file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择 EPSS 文件");
        }
        int updated = vptService.importEpss(file.getBytes(), file.getOriginalFilename());
        return afterFeed("EPSS", updated);
    }

    @PostMapping("/feeds/kev")
    public Map<String, Object> uploadKev(@RequestParam("file") MultipartFile file, HttpServletRequest request) throws Exception {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "system.vuln-config.dedupRule");
        if (file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择在野利用清单");
        }
        int updated = vptService.importKev(file.getBytes(), file.getOriginalFilename());
        return afterFeed("在野利用清单", updated);
    }

    @PostMapping("/feeds/epss/url")
    public Map<String, Object> importEpssUrl(@RequestBody UrlBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "system.vuln-config.dedupRule");
        int updated = vptService.importEpssFromUrl(body.getUrl());
        return afterFeed("EPSS", updated);
    }

    @PostMapping("/feeds/kev/url")
    public Map<String, Object> importKevUrl(@RequestBody UrlBody body, HttpServletRequest request) {
        menuPermissionService.requireAny(currentUserResolver.resolve(request), "system.vuln-config.dedupRule");
        int updated = vptService.importKevFromUrl(body.getUrl());
        return afterFeed("在野利用清单", updated);
    }

    private Map<String, Object> afterFeed(String name, int updated) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("updated", updated);
        try {
            body.put("run", vptService.submit("ALL", null));
            body.put("message", name + "已保存，已开始全量重算");
        } catch (ResponseStatusException ex) {
            if (ex.getStatusCode().value() != 409) {
                throw ex;
            }
            body.put("message", name + "已保存。当前已有计算在进行，完成后请再手动重算一次");
        }
        return body;
    }

    @Getter
    @Setter
    public static class RecalcBody {
        private String scope;
        private Long id;
        private String code;
    }

    @Getter
    @Setter
    public static class UrlBody {
        private String url;
    }
}
