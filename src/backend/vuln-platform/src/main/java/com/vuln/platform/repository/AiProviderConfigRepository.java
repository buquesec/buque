package com.vuln.platform.repository;

import com.vuln.platform.domain.AiProviderConfig;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AiProviderConfigRepository extends JpaRepository<AiProviderConfig, Long> {
}
