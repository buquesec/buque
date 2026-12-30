package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnPostureSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface VulnPostureSnapshotRepository extends JpaRepository<VulnPostureSnapshot, Long> {

    Optional<VulnPostureSnapshot> findByScopeKeyAndRangeCodeAndProjectId(String scopeKey, String rangeCode, Long projectId);
}
