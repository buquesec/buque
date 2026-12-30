package com.vuln.platform.repository;

import com.vuln.platform.domain.ScopeType;
import com.vuln.platform.domain.VulnStatsDaily;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDate;
import java.util.List;
import java.util.Optional;

public interface VulnStatsDailyRepository extends JpaRepository<VulnStatsDaily, Long> {

    Optional<VulnStatsDaily> findByScopeTypeAndScopeIdAndStatDate(ScopeType scopeType, Long scopeId, LocalDate statDate);

    @Query("""
            SELECT s FROM VulnStatsDaily s
            WHERE s.scopeType = :scopeType AND s.scopeId = :scopeId
              AND s.statDate BETWEEN :from AND :to
            ORDER BY s.statDate ASC
            """)
    List<VulnStatsDaily> findRange(@Param("scopeType") ScopeType scopeType,
                                   @Param("scopeId") Long scopeId,
                                   @Param("from") LocalDate from,
                                   @Param("to") LocalDate to);
}
