package com.vuln.platform.repository;

import com.vuln.platform.domain.MappingRule;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface MappingRuleRepository extends JpaRepository<MappingRule, Long> {
    List<MappingRule> findByProfileIdOrderBySortOrderAsc(Long profileId);

    void deleteByProfileId(Long profileId);
}
