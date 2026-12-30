package com.vuln.platform.repository;

import com.vuln.platform.domain.ToolType;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ToolTypeRepository extends JpaRepository<ToolType, Long> {
    Optional<ToolType> findByCode(String code);

    long countBySourceTypeId(Long sourceTypeId);
}
