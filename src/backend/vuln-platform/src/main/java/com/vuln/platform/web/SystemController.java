package com.vuln.platform.web;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.*;
import com.vuln.platform.service.DataScopeService;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.OpLogService;
import com.vuln.platform.service.RoleConfigService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/system")
@RequiredArgsConstructor
public class SystemController {

    private final OrgUnitRepository orgUnitRepository;
    private final SysUserRepository sysUserRepository;
    private final RoleRepository roleRepository;
    private final UserRoleRepository userRoleRepository;
    private final RoleDataScopeRepository roleDataScopeRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final WorkflowBindingRuleRepository workflowBindingRuleRepository;
    private final CurrentUserResolver currentUserResolver;
    private final DataScopeService dataScopeService;
    private final RoleConfigService roleConfigService;
    private final MenuPermissionService menuPermissionService;
    private final OpLogService opLogService;
    private final com.vuln.platform.auth.AuthService authService;

    @GetMapping("/org-units")
    public List<OrgUnit> listOrgUnits() {
        return orgUnitRepository.findAllByOrderBySortOrderAsc();
    }

    @GetMapping("/users")
    public List<Map<String, Object>> listUsers() {
        List<SysUser> users = sysUserRepository.findAll();
        Map<Long, List<Long>> rolesByUser = userRoleRepository.findAll().stream()
                .collect(Collectors.groupingBy(
                        UserRole::getUserId,
                        Collectors.mapping(UserRole::getRoleId, Collectors.toList())));
        List<Map<String, Object>> out = new ArrayList<>();
        for (SysUser u : users) {
            Map<String, Object> row = new HashMap<>();
            row.put("id", u.getId());
            row.put("username", u.getUsername());
            row.put("displayName", u.getDisplayName());
            row.put("label", com.vuln.platform.util.UserLabels.format(u));
            row.put("email", u.getEmail());
            row.put("orgUnitId", u.getOrgUnitId());
            row.put("status", u.getStatus());
            row.put("source", u.getSource());
            row.put("roleIds", rolesByUser.getOrDefault(u.getId(), List.of()));
            out.add(row);
        }
        return out;
    }

    @GetMapping("/roles")
    public List<Map<String, Object>> listRoles() {
        return roleConfigService.listRolesWithMeta();
    }

    @GetMapping("/roles/{id}")
    public Map<String, Object> getRole(@PathVariable Long id) {
        return roleConfigService.getRoleDetail(id);
    }

    @PostMapping("/roles")
    public Role createRole(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.roles.create");
        Role role = roleConfigService.createRole(str(body.get("code")), str(body.get("name")), str(body.get("description")));
        opLogService.info(OpLogService.CAT_ROLE, "CREATE_ROLE", "新建角色",
                "code=" + role.getCode() + ", name=" + role.getName(), op, request);
        return role;
    }

    @PutMapping("/roles/{id}")
    public Role updateRole(@PathVariable Long id, @RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.roles.edit");
        Role role = roleConfigService.updateRole(id, str(body.get("name")), str(body.get("description")));
        opLogService.info(OpLogService.CAT_ROLE, "UPDATE_ROLE", "修改角色",
                "code=" + role.getCode() + ", name=" + role.getName(), op, request);
        return role;
    }

    @DeleteMapping("/roles/{id}")
    public Map<String, Object> deleteRole(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.roles.delete");
        Role existing = roleRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "role not found"));
        roleConfigService.deleteRole(id);
        opLogService.warn(OpLogService.CAT_ROLE, "DELETE_ROLE", "删除角色",
                "code=" + existing.getCode() + ", name=" + existing.getName(), op, request);
        return Map.of("ok", true);
    }

    @PutMapping("/roles/{id}/config")
    public Map<String, Object> saveRoleConfig(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                              HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.roles.config");
        Map<String, Object> detail = roleConfigService.saveRoleConfig(id, body);
        opLogService.info(OpLogService.CAT_ROLE, "SAVE_ROLE_CONFIG", "保存角色配置",
                "roleId=" + id + ", name=" + detail.get("name"), op, request);
        return detail;
    }

    @GetMapping("/menu-catalog")
    public List<Map<String, Object>> menuCatalog() {
        return roleConfigService.menuCatalogTree();
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        SysUser user = currentUserResolver.resolve(request);
        List<Long> roleIds = userRoleRepository.findByUserId(user.getId()).stream()
                .map(UserRole::getRoleId).toList();
        List<Role> roles = roleRepository.findAllById(roleIds);
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        Map<String, Object> body = new HashMap<>();
        body.put("user", user);
        body.put("roles", roles.stream().map(Role::getCode).collect(Collectors.toList()));
        body.put("roleNames", roles.stream().map(Role::getName).collect(Collectors.toList()));
        body.put("roleIds", roleIds);
        body.put("menus", roleConfigService.resolveMenusForUser(user.getId()));
        body.put("dataScope", Map.of(
                "all", scope.all(),
                "projectIds", scope.projectIds(),
                "appSystemIds", scope.appSystemIds(),
                "appSubsystemIds", scope.appSubsystemIds(),
                "orgUnitIds", scope.orgUnitIds(),
                "sourceTypeIds", scope.sourceTypeIds()
        ));
        body.put("scopes", roleDataScopeRepository.findByRoleIdIn(roleIds));
        return body;
    }

    @PostMapping("/org-units")
    public OrgUnit createOrg(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.org.create");
        String code = str(body.get("code"));
        String name = str(body.get("name"));
        if (code == null || code.isBlank() || name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "code/name required");
        }
        Long parentId = body.get("parentId") == null ? null : Long.valueOf(body.get("parentId").toString());
        assertSiblingNameUnique(parentId, name.trim(), null);
        java.time.OffsetDateTime now = java.time.OffsetDateTime.now();
        OrgUnit ou = new OrgUnit();
        ou.setCode(code.trim());
        ou.setName(name.trim());
        ou.setParentId(parentId);
        ou.setSortOrder(body.get("sortOrder") == null ? 0 : Integer.parseInt(body.get("sortOrder").toString()));
        String status = str(body.get("status"));
        ou.setStatus(status == null || status.isBlank() ? "ACTIVE" : status.trim().toUpperCase());
        ou.setSource("MANUAL");
        ou.setCreatedAt(now);
        ou.setUpdatedAt(now);
        OrgUnit saved = orgUnitRepository.save(ou);
        opLogService.info(OpLogService.CAT_ORG, "CREATE_ORG", "新建部门",
                "id=" + saved.getId() + ", code=" + saved.getCode() + ", name=" + saved.getName()
                        + ", parentId=" + saved.getParentId(), op, request);
        return saved;
    }

    @PutMapping("/org-units/{id}")
    public OrgUnit updateOrg(@PathVariable Long id, @RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.org.edit");
        OrgUnit ou = orgUnitRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "org unit not found"));
        String before = "name=" + ou.getName() + ", parentId=" + ou.getParentId();
        if (body.get("name") != null && !str(body.get("name")).isBlank()) {
            ou.setName(str(body.get("name")).trim());
        }
        if (body.containsKey("parentId")) {
            Object pid = body.get("parentId");
            Long parentId = pid == null || "".equals(String.valueOf(pid)) ? null : Long.valueOf(pid.toString());
            if (parentId != null && parentId.equals(id)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能将自己设为上级");
            }
            ou.setParentId(parentId);
        }
        assertSiblingNameUnique(ou.getParentId(), ou.getName(), id);
        if (body.get("status") != null && !str(body.get("status")).isBlank()) {
            ou.setStatus(str(body.get("status")).trim().toUpperCase());
        }
        ou.setUpdatedAt(java.time.OffsetDateTime.now());
        OrgUnit saved = orgUnitRepository.save(ou);
        opLogService.info(OpLogService.CAT_ORG, "UPDATE_ORG", "编辑部门",
                "id=" + id + ", before={" + before + "}, after={name=" + saved.getName()
                        + ", parentId=" + saved.getParentId() + "}", op, request);
        return saved;
    }

    @Transactional
    @DeleteMapping("/org-units/{id}")
    public Map<String, Object> deleteOrg(@PathVariable Long id, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.org.delete");
        OrgUnit ou = orgUnitRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "部门不存在"));
        if ("ROOT".equalsIgnoreCase(ou.getCode())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "根组织不可删除");
        }
        if (orgUnitRepository.existsByParentId(id)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请先删除子部门");
        }
        if (sysUserRepository.existsByOrgUnitId(id)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "部门下仍有人员，无法删除");
        }
        if (appSystemRepository.existsByDeptId(id)
                || appSystemRepository.existsByBizDeptId(id)
                || appSystemRepository.existsByDevDeptId(id)
                || appSubsystemRepository.existsByBizDeptId(id)
                || appSubsystemRepository.existsByDevDeptId(id)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仍有应用系统或系统模块关联该部门，无法删除");
        }
        if (projectAssetRepository.existsByOwnerDeptId(id)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仍有项目资产关联该部门，无法删除");
        }
        if (workflowBindingRuleRepository.existsByOrgUnitId(id)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "仍有流程绑定规则关联该部门，无法删除");
        }
        // Role scopes that only pin this org: drop with the dept (not a "child data" blocker)
        roleDataScopeRepository.deleteByScopeTypeAndScopeId("ORG_UNIT", id);
        // vulnerability.org_unit_* is a historical snapshot (no FK); org delete is allowed
        orgUnitRepository.delete(ou);
        opLogService.warn(OpLogService.CAT_ORG, "DELETE_ORG", "删除部门",
                "id=" + id + ", code=" + ou.getCode() + ", name=" + ou.getName(), op, request);
        return Map.of("ok", true);
    }

    private void assertSiblingNameUnique(Long parentId, String name, Long excludeId) {
        if (orgUnitRepository.existsSiblingWithSameName(parentId, name, excludeId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "同一上级下已存在同名部门");
        }
    }

    @PostMapping("/users")
    public Map<String, Object> createUser(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        menuPermissionService.requireAny(op, "system.users.create");
        String username = str(body.get("username"));
        String displayName = str(body.get("displayName"));
        if (username == null || username.isBlank() || displayName == null || displayName.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "username/displayName required");
        }
        if (sysUserRepository.findByUsername(username.trim()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "username exists");
        }
        assertEmailAvailable(str(body.get("email")), null);
        java.time.OffsetDateTime now = java.time.OffsetDateTime.now();
        SysUser u = new SysUser();
        u.setUsername(username.trim());
        u.setDisplayName(displayName.trim());
        u.setEmail(str(body.get("email")));
        if (body.get("orgUnitId") != null) {
            u.setOrgUnitId(Long.valueOf(body.get("orgUnitId").toString()));
        }
        String status = str(body.get("status"));
        u.setStatus(status == null || status.isBlank() ? "ACTIVE" : status.trim().toUpperCase());
        u.setSource("MANUAL");
        u.setCreatedAt(now);
        u.setUpdatedAt(now);
        String password = str(body.get("password"));
        boolean useDefault = password == null || password.isBlank();
        if (useDefault) {
            password = com.vuln.platform.auth.AuthService.DEFAULT_PASSWORD;
        }
        authService.applyPassword(u, password, useDefault);
        SysUser saved = sysUserRepository.save(u);
        if (body.containsKey("roleIds")) {
            roleConfigService.replaceUserRoles(saved.getId(), toLongList(body.get("roleIds")));
        }
        opLogService.info(OpLogService.CAT_USER, "CREATE_USER", "新建人员",
                "id=" + saved.getId() + ", username=" + saved.getUsername(), op, request);
        return toUserMap(saved);
    }

    @PutMapping("/users/{id}")
    public Map<String, Object> updateUser(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                          HttpServletRequest request) {
        SysUser op = currentUserResolver.resolve(request);
        SysUser u = sysUserRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "user not found"));
        requireUserWritePermission(op, id, body);
        String beforeStatus = u.getStatus();
        if (body.get("displayName") != null && !str(body.get("displayName")).isBlank()) {
            u.setDisplayName(str(body.get("displayName")).trim());
        }
        if (body.containsKey("email")) {
            String email = str(body.get("email"));
            assertEmailAvailable(email, id);
            u.setEmail(email);
        }
        if (body.containsKey("orgUnitId")) {
            Object oid = body.get("orgUnitId");
            u.setOrgUnitId(oid == null || "".equals(String.valueOf(oid)) ? null : Long.valueOf(oid.toString()));
        }
        if (body.get("status") != null && !str(body.get("status")).isBlank()) {
            u.setStatus(str(body.get("status")).trim().toUpperCase());
        }
        boolean self = op.getId().equals(id);
        boolean adminReset = Boolean.TRUE.equals(body.get("adminReset"))
                || "true".equalsIgnoreCase(str(body.get("adminReset")));
        String newPassword = str(body.get("password"));
        boolean passwordChanged = false;
        if (adminReset || (!self && newPassword != null && !newPassword.isBlank())) {
            if (self) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能重置本人密码，请走修改密码");
            }
            menuPermissionService.requireAny(op, "system.users.resetPassword");
            String chosen = newPassword == null || newPassword.isBlank()
                    ? com.vuln.platform.auth.AuthService.DEFAULT_PASSWORD : newPassword;
            boolean initial = com.vuln.platform.auth.AuthService.DEFAULT_PASSWORD.equals(chosen);
            authService.applyPassword(u, chosen, initial);
            passwordChanged = true;
        } else if (newPassword != null && !newPassword.isBlank()) {
            if (!self) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "修改他人密码请使用管理员重置；修改本人密码需提供原密码");
            }
            String oldPassword = str(body.get("oldPassword"));
            if (oldPassword == null || oldPassword.isBlank()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "修改本人密码需填写原密码");
            }
            authService.assertOldPassword(u, oldPassword);
            authService.applyPassword(u, newPassword, false);
            passwordChanged = true;
        }
        u.setUpdatedAt(java.time.OffsetDateTime.now());
        SysUser saved = sysUserRepository.save(u);
        if (body.containsKey("roleIds")) {
            roleConfigService.replaceUserRoles(saved.getId(), toLongList(body.get("roleIds")));
        }
        String action = passwordChanged
                ? (op.getId().equals(id) ? "CHANGE_USER_PASSWORD" : "RESET_USER_PASSWORD")
                : (beforeStatus != null && !beforeStatus.equals(saved.getStatus()) ? "UPDATE_USER_STATUS" : "UPDATE_USER");
        String level = action.contains("PASSWORD") || action.contains("STATUS")
                ? OpLogService.LVL_WARN : OpLogService.LVL_INFO;
        String title = switch (action) {
            case "CHANGE_USER_PASSWORD" -> "人员修改密码";
            case "RESET_USER_PASSWORD" -> "管理员重置密码";
            case "UPDATE_USER_STATUS" -> "更新人员状态";
            default -> "更新人员";
        };
        opLogService.record(OpLogService.CAT_USER, level, action, title,
                "id=" + id + ", username=" + saved.getUsername() + ", status=" + saved.getStatus(),
                true, op, null, request);
        return toUserMap(saved);
    }

    private void requireUserWritePermission(SysUser op, Long targetUserId, Map<String, Object> body) {
        boolean self = op.getId().equals(targetUserId);
        boolean adminReset = Boolean.TRUE.equals(body.get("adminReset"))
                || "true".equalsIgnoreCase(str(body.get("adminReset")));
        String newPassword = str(body.get("password"));
        boolean selfPasswordOnly = self
                && newPassword != null
                && !newPassword.isBlank()
                && !adminReset
                && body.get("displayName") == null
                && !body.containsKey("email")
                && !body.containsKey("orgUnitId")
                && !body.containsKey("roleIds")
                && (body.get("status") == null || str(body.get("status")).isBlank());
        if (selfPasswordOnly) {
            return;
        }
        if (adminReset) {
            menuPermissionService.requireAny(op, "system.users.resetPassword");
            return;
        }
        boolean statusChanging = body.get("status") != null && !str(body.get("status")).isBlank();
        boolean profileChanging = (body.get("displayName") != null && !str(body.get("displayName")).isBlank())
                || body.containsKey("email")
                || body.containsKey("orgUnitId")
                || body.containsKey("roleIds")
                || (newPassword != null && !newPassword.isBlank());
        if (statusChanging && !profileChanging) {
            menuPermissionService.requireAny(op, "system.users.status", "system.users.edit");
            return;
        }
        menuPermissionService.requireAny(op, "system.users.edit");
    }

    private Map<String, Object> toUserMap(SysUser u) {
        Map<String, Object> row = new HashMap<>();
        row.put("id", u.getId());
        row.put("username", u.getUsername());
        row.put("displayName", u.getDisplayName());
        row.put("label", com.vuln.platform.util.UserLabels.format(u));
        row.put("email", u.getEmail());
        row.put("orgUnitId", u.getOrgUnitId());
        row.put("status", u.getStatus());
        row.put("source", u.getSource());
        row.put("roleIds", userRoleRepository.findByUserId(u.getId()).stream()
                .map(UserRole::getRoleId).toList());
        return row;
    }

    private static List<Long> toLongList(Object raw) {
        if (raw == null) return List.of();
        if (!(raw instanceof List<?> list)) return List.of();
        List<Long> out = new ArrayList<>();
        for (Object o : list) {
            if (o != null && !"".equals(String.valueOf(o))) {
                out.add(Long.valueOf(o.toString()));
            }
        }
        return out;
    }

    private void assertEmailAvailable(String email, Long excludeUserId) {
        if (email == null || email.isBlank()) {
            return;
        }
        boolean taken = sysUserRepository.findByEmailIgnoreCase(email.trim()).stream()
                .anyMatch(u -> excludeUserId == null || !excludeUserId.equals(u.getId()));
        if (taken) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "邮箱已被其他账号使用");
        }
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }
}
