package com.vuln.platform.repository;

import com.vuln.platform.domain.AiSuggestion;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AiSuggestionRepository extends JpaRepository<AiSuggestion, Long> {

    Optional<AiSuggestion> findFirstByFeatureAndTargetTypeAndTargetIdOrderByCreatedAtDesc(
            String feature, String targetType, Long targetId);
}
