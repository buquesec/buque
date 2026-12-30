package com.vuln.platform.repository;

import com.vuln.platform.domain.ScanFinding;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface ScanFindingRepository extends JpaRepository<ScanFinding, Long> {

    List<ScanFinding> findByScanTaskId(Long scanTaskId);

    List<ScanFinding> findBySyncJobId(Long syncJobId);

    List<ScanFinding> findByVulnerabilityIdIn(Collection<Long> vulnerabilityIds);

    void deleteByScanTaskId(Long scanTaskId);
}
