package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnWhitelistRule;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.List;

public interface VulnWhitelistRuleRepository extends JpaRepository<VulnWhitelistRule, Long> {

    @Query("""
            SELECT r FROM VulnWhitelistRule r
            WHERE (:status IS NULL OR :status = '' OR r.status = :status)
              AND (
                    :keyword IS NULL OR :keyword = ''
                    OR LOWER(r.ruleNo) LIKE LOWER(CONCAT('%', :keyword, '%'))
                    OR LOWER(COALESCE(r.matchCve, '')) LIKE LOWER(CONCAT('%', :keyword, '%'))
                    OR LOWER(COALESCE(r.matchVendorVulnId, '')) LIKE LOWER(CONCAT('%', :keyword, '%'))
                    OR LOWER(r.reason) LIKE LOWER(CONCAT('%', :keyword, '%'))
                  )
            ORDER BY r.id DESC
            """)
    Page<VulnWhitelistRule> search(
            @Param("status") String status,
            @Param("keyword") String keyword,
            Pageable pageable);

    List<VulnWhitelistRule> findByStatus(String status);

    List<VulnWhitelistRule> findByStatusAndExpiresAtIsNotNull(String status);

    @Query("""
            SELECT r FROM VulnWhitelistRule r
            WHERE r.status = 'ACTIVE'
              AND r.expiresAt IS NOT NULL
              AND r.expiresAt < :now
            """)
    List<VulnWhitelistRule> findExpiredActive(@Param("now") OffsetDateTime now);

    @Query("""
            SELECT r FROM VulnWhitelistRule r
            WHERE r.status = 'ACTIVE'
              AND (r.expiresAt IS NULL OR r.expiresAt > :now)
              AND (
                    (r.matchType = 'SINGLE_VULN' AND r.matchVulnerabilityId = :vulnId)
                    OR (r.matchType = 'CVE' AND r.matchCve IS NOT NULL AND LOWER(r.matchCve) = LOWER(:cveId))
                    OR (r.matchType = 'VENDOR_VULN_ID' AND r.matchVendorVulnId IS NOT NULL
                        AND LOWER(r.matchVendorVulnId) = LOWER(:vendorVulnId))
                    OR (r.matchType = 'FINGERPRINT' AND r.matchFingerprint IS NOT NULL
                        AND r.matchFingerprint = :fingerprint)
                  )
            ORDER BY r.id DESC
            """)
    List<VulnWhitelistRule> findCandidateActiveRules(
            @Param("now") OffsetDateTime now,
            @Param("vulnId") Long vulnId,
            @Param("cveId") String cveId,
            @Param("vendorVulnId") String vendorVulnId,
            @Param("fingerprint") String fingerprint);
}
