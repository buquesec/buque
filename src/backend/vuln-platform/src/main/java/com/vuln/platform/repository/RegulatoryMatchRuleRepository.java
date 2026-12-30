package com.vuln.platform.repository;

import com.vuln.platform.domain.RegulatoryMatchRule;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RegulatoryMatchRuleRepository extends JpaRepository<RegulatoryMatchRule, Long> {
}
