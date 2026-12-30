package com.vuln.platform.repository;

import com.vuln.platform.domain.AppSubsystem;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface AppSubsystemRepository extends JpaRepository<AppSubsystem, Long> {

    Optional<AppSubsystem> findByCode(String code);

    List<AppSubsystem> findByAppSystemId(Long appSystemId);

    List<AppSubsystem> findByAppSystemIdIn(Collection<Long> appSystemIds);

    long countByAppSystemId(Long appSystemId);

    boolean existsByBizDeptId(Long bizDeptId);

    boolean existsByDevDeptId(Long devDeptId);
}
