package com.vuln.platform.repository;

import com.vuln.platform.domain.AppSystemVersion;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface AppSystemVersionRepository extends JpaRepository<AppSystemVersion, Long> {

    List<AppSystemVersion> findByAppSystemIdOrderByCreatedAtDesc(Long appSystemId);

    List<AppSystemVersion> findByAppSystemIdInOrderByCreatedAtDesc(List<Long> appSystemIds);

    Optional<AppSystemVersion> findByAppSystemIdAndLatestTrue(Long appSystemId);

    Optional<AppSystemVersion> findByAppSystemIdAndVersion(Long appSystemId, String version);

    @Modifying
    @Query("update AppSystemVersion v set v.latest = false where v.appSystemId = :systemId")
    void clearLatest(@Param("systemId") Long systemId);
}
