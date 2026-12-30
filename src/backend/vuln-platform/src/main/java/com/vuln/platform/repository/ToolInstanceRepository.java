package com.vuln.platform.repository;

import com.vuln.platform.domain.ToolInstance;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ToolInstanceRepository extends JpaRepository<ToolInstance, Long> {
    Optional<ToolInstance> findByCode(String code);
}
