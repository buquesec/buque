package com.vuln.platform.repository;

import com.vuln.platform.domain.Workflow;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface WorkflowRepository extends JpaRepository<Workflow, Long> {

    Optional<Workflow> findByCode(String code);

    Optional<Workflow> findByIsDefaultTrue();

    @Modifying
    @Query("UPDATE Workflow w SET w.isDefault = false WHERE w.isDefault = true AND w.id <> :excludeId")
    void clearDefaultExcept(Long excludeId);

    @Modifying
    @Query("UPDATE Workflow w SET w.isDefault = false WHERE w.isDefault = true")
    void clearAllDefaults();
}
