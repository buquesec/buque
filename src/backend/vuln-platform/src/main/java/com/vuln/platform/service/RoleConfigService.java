package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.*;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class RoleConfigService {

    private static final Set<String> SCOPE_TYPES = Set.of(
            "ALL", "PROJECT", "APP_SYSTEM", "APP_SUBSYSTEM",
            "ORG_UNIT", "ORG_UNIT_TREE", "ORG_SELF", "ORG_SELF_TREE",
            "SOURCE_TYPE");

    private final RoleRepository roleRepository;
    private final RoleDataScopeRepository roleDataScopeRepository;
    private final RoleMenuRepository roleMenuRepository;
    private final UserRoleRepository userRoleRepository;
    private final SysUserRepository sysUserRepository;

    public List<Map<String, Object>> listRolesWithMeta() {
        List<Role> roles = roleRepository.findAll();
        Map<Long, Long> memberCounts = userRoleRepository.findAll().stream()
                .collect(Collectors.groupingBy(UserRole::getRoleId, Collectors.counting()));
        return roles.stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId());
            m.put("code", r.getCode());
            m.put("name", r.getName());
            m.put("description", r.getDescription());
            m.put("memberCount", memberCounts.getOrDefault(r.getId(), 0L));
            return m;
        }).toList();
    }

    public Map<String, Object> getRoleDetail(Long roleId) {
        Role role = requireRole(roleId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", role.getId());
        body.put("code", role.getCode());
        body.put("name", role.getName());
        body.put("description", role.getDescription());
        body.put("menus", roleMenuRepository.findByRoleId(roleId).stream()
                .map(RoleMenu::getMenuCode).sorted().toList());
        body.put("scopes", roleDataScopeRepository.findByRoleId(roleId).stream().map(s -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scopeType", s.getScopeType());
            row.put("scopeId", s.getScopeId());
            return row;
        }).toList());
        body.put("memberIds", userRoleRepository.findByRoleId(roleId).stream()
                .map(UserRole::getUserId).sorted().toList());
        return body;
    }

    @Transactional
    public Role createRole(String code, String name, String description) {
        if (code == null || code.isBlank() || name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "code/name required");
        }
        String normalized = code.trim().toUpperCase();
        if (roleRepository.findAll().stream().anyMatch(r -> r.getCode().equalsIgnoreCase(normalized))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "角色编码已存在");
        }
        OffsetDateTime now = OffsetDateTime.now();
        Role role = new Role();
        role.setCode(normalized);
        role.setName(name.trim());
        role.setDescription(description == null || description.isBlank() ? null : description.trim());
        role.setCreatedAt(now);
        role.setUpdatedAt(now);
        Role saved = roleRepository.save(role);
        replaceMenus(saved.getId(), List.of(
                "vuln.list", "vuln.detail", "discovery.tasks", "profile.security"));
        return saved;
    }

    @Transactional
    public Role updateRole(Long roleId, String name, String description) {
        Role role = requireRole(roleId);
        if (name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "角色名称不能为空");
        }
        role.setName(name.trim());
        role.setDescription(description == null || description.isBlank() ? null : description.trim());
        role.setUpdatedAt(OffsetDateTime.now());
        return roleRepository.save(role);
    }

    @Transactional
    public void deleteRole(Long roleId) {
        Role role = requireRole(roleId);
        if ("PLATFORM_ADMIN".equalsIgnoreCase(role.getCode())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统内置管理员角色不可删除");
        }
        List<UserRole> members = userRoleRepository.findByRoleId(roleId);
        if (members != null && !members.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "角色下还有 " + members.size() + " 名用户，请先移除后再删除");
        }
        roleMenuRepository.deleteByRoleId(roleId);
        roleDataScopeRepository.deleteByRoleId(roleId);
        userRoleRepository.deleteByRoleId(roleId);
        roleRepository.delete(role);
    }

    @Transactional
    public Map<String, Object> saveRoleConfig(Long roleId, Map<String, Object> body) {
        Role role = requireRole(roleId);
        if (body.get("name") != null && !String.valueOf(body.get("name")).isBlank()) {
            role.setName(String.valueOf(body.get("name")).trim());
        }
        if (body.containsKey("description")) {
            Object d = body.get("description");
            role.setDescription(d == null || String.valueOf(d).isBlank() ? null : String.valueOf(d).trim());
        }
        role.setUpdatedAt(OffsetDateTime.now());
        roleRepository.save(role);

        if (body.containsKey("menus")) {
            replaceMenus(roleId, toStringList(body.get("menus")));
        }
        if (body.containsKey("scopes")) {
            replaceScopes(roleId, body.get("scopes"));
        }
        if (body.containsKey("memberIds")) {
            replaceMembers(roleId, toLongList(body.get("memberIds")));
        }
        return getRoleDetail(roleId);
    }

    @Transactional
    public void replaceUserRoles(Long userId, List<Long> roleIds) {
        if (!sysUserRepository.existsById(userId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "user not found");
        }
        userRoleRepository.deleteByUserId(userId);
        userRoleRepository.flush();
        if (roleIds == null || roleIds.isEmpty()) {
            return;
        }
        Set<Long> unique = new LinkedHashSet<>(roleIds);
        for (Long roleId : unique) {
            requireRole(roleId);
            UserRole ur = new UserRole();
            ur.setUserId(userId);
            ur.setRoleId(roleId);
            userRoleRepository.save(ur);
        }
    }

    public List<String> resolveMenusForUser(Long userId) {
        List<UserRole> links = userRoleRepository.findByUserId(userId);
        if (links.isEmpty()) {
            return List.of();
        }
        Set<Long> roleIds = links.stream().map(UserRole::getRoleId).collect(Collectors.toSet());
        List<String> raw = roleMenuRepository.findByRoleIdIn(roleIds).stream()
                .map(RoleMenu::getMenuCode)
                .toList();
        return PermissionCatalog.expandLegacy(raw);
    }

    public List<Map<String, Object>> menuCatalogTree() {
        return PermissionCatalog.treeAsMaps();
    }

    private void replaceMenus(Long roleId, List<String> menus) {
        roleMenuRepository.deleteByRoleId(roleId);
        roleMenuRepository.flush();
        OffsetDateTime now = OffsetDateTime.now();
        Set<String> selectable = PermissionCatalog.selectableCodes();
        Set<String> unique = new LinkedHashSet<>();
        for (String raw : menus) {
            if (raw == null || raw.isBlank()) continue;
            String code = raw.trim();
            if (selectable.contains(code)) {
                unique.add(code);
                continue;
            }
            List<String> expanded = PermissionCatalog.expandLegacy(List.of(code));
            if (expanded.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知权限: " + code);
            }
            unique.addAll(expanded);
        }
        unique.retainAll(selectable);
        for (String code : unique) {
            RoleMenu rm = new RoleMenu();
            rm.setRoleId(roleId);
            rm.setMenuCode(code);
            rm.setCreatedAt(now);
            roleMenuRepository.save(rm);
        }
    }

    private void replaceScopes(Long roleId, Object rawScopes) {
        roleDataScopeRepository.deleteByRoleId(roleId);
        roleDataScopeRepository.flush();
        if (!(rawScopes instanceof List<?> list)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopes must be array");
        }
        OffsetDateTime now = OffsetDateTime.now();
        boolean hasAll = false;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> map)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid scope item");
            }
            Object typeObj = map.get("scopeType");
            if (typeObj == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "scopeType required");
            }
            String type = String.valueOf(typeObj).trim().toUpperCase();
            if (!SCOPE_TYPES.contains(type)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported scopeType: " + type);
            }
            Long scopeId = null;
            Object sid = map.get("scopeId");
            if (sid != null && !"".equals(String.valueOf(sid))) {
                scopeId = Long.valueOf(sid.toString());
            }
            if ("ALL".equals(type) || "ORG_SELF".equals(type) || "ORG_SELF_TREE".equals(type)) {
                hasAll = "ALL".equals(type);
                scopeId = null;
            } else if (scopeId == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, type + " 需要指定 scopeId");
            }
            RoleDataScope scope = new RoleDataScope();
            scope.setRoleId(roleId);
            scope.setScopeType(type);
            scope.setScopeId(scopeId);
            scope.setCreatedAt(now);
            roleDataScopeRepository.save(scope);
        }
        if (hasAll && list.size() > 1) {
            roleDataScopeRepository.deleteByRoleId(roleId);
            roleDataScopeRepository.flush();
            RoleDataScope all = new RoleDataScope();
            all.setRoleId(roleId);
            all.setScopeType("ALL");
            all.setScopeId(null);
            all.setCreatedAt(now);
            roleDataScopeRepository.save(all);
        }
    }

    private void replaceMembers(Long roleId, List<Long> memberIds) {
        userRoleRepository.deleteByRoleId(roleId);
        userRoleRepository.flush();
        if (memberIds == null || memberIds.isEmpty()) {
            return;
        }
        Set<Long> unique = new LinkedHashSet<>(memberIds);
        for (Long userId : unique) {
            if (!sysUserRepository.existsById(userId)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "用户不存在: " + userId);
            }
            UserRole ur = new UserRole();
            ur.setUserId(userId);
            ur.setRoleId(roleId);
            userRoleRepository.save(ur);
        }
    }

    private Role requireRole(Long roleId) {
        return roleRepository.findById(roleId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "role not found"));
    }

    private static List<String> toStringList(Object raw) {
        if (raw == null) return List.of();
        if (!(raw instanceof List<?> list)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "menus must be array");
        }
        List<String> out = new ArrayList<>();
        for (Object o : list) {
            if (o != null) out.add(String.valueOf(o));
        }
        return out;
    }

    private static List<Long> toLongList(Object raw) {
        if (raw == null) return List.of();
        if (!(raw instanceof List<?> list)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "memberIds must be array");
        }
        List<Long> out = new ArrayList<>();
        for (Object o : list) {
            if (o != null && !"".equals(String.valueOf(o))) {
                out.add(Long.valueOf(o.toString()));
            }
        }
        return out;
    }
}
