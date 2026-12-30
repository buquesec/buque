package com.vuln.platform.repository;

import com.vuln.platform.domain.RemediationReportItem;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RemediationReportItemRepository extends JpaRepository<RemediationReportItem, Long> {
    List<RemediationReportItem> findByReportIdOrderByIdAsc(Long reportId);

    boolean existsByVulnIdAndItemStatus(Long vulnId, String itemStatus);
}
