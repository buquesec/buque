package com.vuln.platform.repository;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.VulnProfileSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface VulnProfileSnapshotRepository extends JpaRepository<VulnProfileSnapshot, Long> {
    Optional<VulnProfileSnapshot> findByScopeTypeAndScopeId(ScopeType scopeType, Long scopeId);
}
