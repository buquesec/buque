package com.vuln.platform.repository;

import com.vuln.platform.domain.OpenIntegration;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface OpenIntegrationRepository extends JpaRepository<OpenIntegration, Long> {

    List<OpenIntegration> findAllByOrderByIdDesc();

    boolean existsByNameIgnoreCase(String name);
}
