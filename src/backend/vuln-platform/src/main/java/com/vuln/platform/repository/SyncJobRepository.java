package com.vuln.platform.repository;

import com.vuln.platform.domain.SyncJob;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SyncJobRepository extends JpaRepository<SyncJob, Long> {
    void deleteByScanTaskId(Long scanTaskId);

    List<SyncJob> findByScanTaskIdOrderByIdDesc(Long scanTaskId);
}
