package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnDispositionHistory;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface VulnDispositionHistoryRepository extends JpaRepository<VulnDispositionHistory, Long> {

    List<VulnDispositionHistory> findByVulnIdOrderByCreatedAtDesc(Long vulnId);
}
