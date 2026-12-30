package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnBaseline;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface VulnBaselineRepository extends JpaRepository<VulnBaseline, Long> {

    Page<VulnBaseline> findByStatusOrderByIdDesc(String status, Pageable pageable);

    @Query("""
            SELECT b FROM VulnBaseline b
            WHERE (:status IS NULL OR :status = '' OR b.status = :status)
              AND (:scopeType IS NULL OR b.scopeType = :scopeType)
              AND (:scopeId IS NULL OR b.scopeId = :scopeId)
              AND (
                    :keyword IS NULL OR :keyword = ''
                    OR LOWER(b.name) LIKE LOWER(CONCAT('%', :keyword, '%'))
                  )
            ORDER BY b.id DESC
            """)
    Page<VulnBaseline> search(
            @Param("status") String status,
            @Param("scopeType") com.vuln.platform.domain.ScopeType scopeType,
            @Param("scopeId") Long scopeId,
            @Param("keyword") String keyword,
            Pageable pageable);

    List<VulnBaseline> findByScopeTypeAndScopeIdAndStatus(
            com.vuln.platform.domain.ScopeType scopeType, Long scopeId, String status);
}
