package com.vuln.platform.repository;

import com.vuln.platform.domain.AppSubsystemVersion;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface AppSubsystemVersionRepository extends JpaRepository<AppSubsystemVersion, Long> {

    List<AppSubsystemVersion> findByAppSubsystemIdOrderByCreatedAtDesc(Long appSubsystemId);

    List<AppSubsystemVersion> findByAppSubsystemIdInOrderByCreatedAtDesc(List<Long> appSubsystemIds);

    Optional<AppSubsystemVersion> findByAppSubsystemIdAndLatestTrue(Long appSubsystemId);

    Optional<AppSubsystemVersion> findByAppSubsystemIdAndVersion(Long appSubsystemId, String version);

    @Modifying
    @Query("update AppSubsystemVersion v set v.latest = false where v.appSubsystemId = :subsystemId")
    void clearLatest(@Param("subsystemId") Long subsystemId);
}
