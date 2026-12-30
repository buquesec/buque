package com.vuln.platform.web;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.service.UserPrefService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/me/prefs")
@RequiredArgsConstructor
public class UserPrefController {

    private final CurrentUserResolver currentUserResolver;
    private final UserPrefService userPrefService;

    @GetMapping("/{key:.+}")
    public Map<String, Object> get(@PathVariable String key, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return userPrefService.get(user.getId(), key);
    }

    @PutMapping("/{key:.+}")
    public Map<String, Object> put(@PathVariable String key, @RequestBody Map<String, Object> body,
                                   HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        return userPrefService.put(user.getId(), key, body);
    }

    @DeleteMapping("/{key:.+}")
    public Map<String, Object> delete(@PathVariable String key, HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        userPrefService.delete(user.getId(), key);
        return Map.of("ok", true);
    }
}
