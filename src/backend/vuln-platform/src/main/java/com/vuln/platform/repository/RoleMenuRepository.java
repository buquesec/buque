package com.vuln.platform.repository;

import com.vuln.platform.domain.RoleMenu;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface RoleMenuRepository extends JpaRepository<RoleMenu, Long> {
    List<RoleMenu> findByRoleId(Long roleId);

    List<RoleMenu> findByRoleIdIn(Collection<Long> roleIds);

    void deleteByRoleId(Long roleId);
}
