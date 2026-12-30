package com.vuln.platform.repository;

import com.vuln.platform.domain.AppSystem;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AppSystemRepository extends JpaRepository<AppSystem, Long> {

    Optional<AppSystem> findByCode(String code);

    boolean existsByDeptId(Long deptId);

    boolean existsByBizDeptId(Long bizDeptId);

    boolean existsByDevDeptId(Long devDeptId);
}
