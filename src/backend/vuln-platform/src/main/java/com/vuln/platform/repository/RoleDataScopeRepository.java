package com.vuln.platform.repository;

import com.vuln.platform.domain.RoleDataScope;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;

public interface RoleDataScopeRepository extends JpaRepository<RoleDataScope, Long> {
    List<RoleDataScope> findByRoleId(Long roleId);

    List<RoleDataScope> findByRoleIdIn(Collection<Long> roleIds);

    boolean existsByScopeTypeAndScopeId(String scopeType, Long scopeId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("DELETE FROM RoleDataScope r WHERE r.scopeType = :scopeType AND r.scopeId = :scopeId")
    int deleteByScopeTypeAndScopeId(@Param("scopeType") String scopeType, @Param("scopeId") Long scopeId);

    void deleteByRoleId(Long roleId);
}
