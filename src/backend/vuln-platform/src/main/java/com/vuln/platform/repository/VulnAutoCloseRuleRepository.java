package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnAutoCloseRule;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VulnAutoCloseRuleRepository extends JpaRepository<VulnAutoCloseRule, Long> {
}
