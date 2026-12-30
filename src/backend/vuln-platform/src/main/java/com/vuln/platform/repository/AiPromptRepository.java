package com.vuln.platform.repository;

import com.vuln.platform.domain.AiPrompt;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AiPromptRepository extends JpaRepository<AiPrompt, String> {
}
