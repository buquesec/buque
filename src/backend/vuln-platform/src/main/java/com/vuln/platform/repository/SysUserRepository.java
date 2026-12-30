package com.vuln.platform.repository;

import com.vuln.platform.domain.SysUser;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface SysUserRepository extends JpaRepository<SysUser, Long> {
    Optional<SysUser> findByUsername(String username);

    java.util.List<SysUser> findByEmailIgnoreCase(String email);

    boolean existsByOrgUnitId(Long orgUnitId);
}
