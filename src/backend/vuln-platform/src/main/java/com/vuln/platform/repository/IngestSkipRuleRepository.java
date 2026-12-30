package com.vuln.platform.repository;

import com.vuln.platform.domain.IngestSkipRule;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface IngestSkipRuleRepository extends JpaRepository<IngestSkipRule, Long> {

    List<IngestSkipRule> findByEnabledTrueOrderByPriorityAsc();
}
