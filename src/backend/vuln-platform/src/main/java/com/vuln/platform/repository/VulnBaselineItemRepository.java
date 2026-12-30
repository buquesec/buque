package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnBaselineItem;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface VulnBaselineItemRepository extends JpaRepository<VulnBaselineItem, Long> {

    Optional<VulnBaselineItem> findByBaselineIdAndVulnerabilityId(Long baselineId, Long vulnerabilityId);

    Page<VulnBaselineItem> findByBaselineIdAndItemStatusOrderByIdDesc(
            Long baselineId, String itemStatus, Pageable pageable);

    List<VulnBaselineItem> findByVulnerabilityIdAndItemStatus(Long vulnerabilityId, String itemStatus);

    @Query("""
            SELECT COUNT(i) FROM VulnBaselineItem i, VulnBaseline b
            WHERE i.baselineId = b.id
              AND i.vulnerabilityId = :vulnId
              AND i.itemStatus = 'ACTIVE'
              AND b.status = 'ACTIVE'
            """)
    long countActiveMembership(@Param("vulnId") Long vulnId);

    @Query("""
            SELECT i FROM VulnBaselineItem i, VulnBaseline b
            WHERE i.baselineId = b.id
              AND i.vulnerabilityId = :vulnId
              AND i.itemStatus = 'ACTIVE'
              AND b.status = 'ACTIVE'
            """)
    List<VulnBaselineItem> findActiveMemberships(@Param("vulnId") Long vulnId);

    List<VulnBaselineItem> findByBaselineIdAndItemStatus(Long baselineId, String itemStatus);

    List<VulnBaselineItem> findByBaselineId(Long baselineId);
}
