package com.vuln.platform.repository;

import com.vuln.platform.domain.ScanTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface ScanTaskRepository extends JpaRepository<ScanTask, Long>, JpaSpecificationExecutor<ScanTask> {

    Optional<ScanTask> findByTaskNo(String taskNo);

    List<ScanTask> findByStatusIn(Collection<String> statuses);

    long countByProjectAssetId(Long projectAssetId);

    long countByAppSystemId(Long appSystemId);

    long countByAppSubsystemId(Long appSubsystemId);

    long countByProjectAssetIdAndCreatedAtGreaterThanEqual(Long projectAssetId, OffsetDateTime from);

    long countByAppSystemIdAndCreatedAtGreaterThanEqual(Long appSystemId, OffsetDateTime from);

    long countByAppSubsystemIdAndCreatedAtGreaterThanEqual(Long appSubsystemId, OffsetDateTime from);

    @Query("""
            select max(coalesce(t.finishedAt, t.createdAt)) from ScanTask t
            where t.projectAssetId = :id
            """)
    OffsetDateTime findLastScanAtByProject(@Param("id") Long id);

    @Query("""
            select max(coalesce(t.finishedAt, t.createdAt)) from ScanTask t
            where t.appSystemId = :id
            """)
    OffsetDateTime findLastScanAtByAppSystem(@Param("id") Long id);

    @Query("""
            select max(coalesce(t.finishedAt, t.createdAt)) from ScanTask t
            where t.appSubsystemId = :id
            """)
    OffsetDateTime findLastScanAtByAppSubsystem(@Param("id") Long id);
}
