package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkOrderItem;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface WorkOrderItemRepository extends JpaRepository<WorkOrderItem, Long> {

    List<WorkOrderItem> findByWorkOrderIdOrderByIdAsc(Long workOrderId);

    List<WorkOrderItem> findByWorkOrderIdAndActiveTrueOrderByIdAsc(Long workOrderId);

    Optional<WorkOrderItem> findFirstByVulnerabilityIdAndActiveTrue(Long vulnerabilityId);

    boolean existsByVulnerabilityIdAndActiveTrue(Long vulnerabilityId);

    @Query("select distinct i.vulnerabilityId from WorkOrderItem i")
    List<Long> findDistinctVulnerabilityIds();

    @Query("select distinct i.workOrderId from WorkOrderItem i where i.vulnerabilityId = :vulnId")
    List<Long> findWorkOrderIdsByVulnerabilityId(@Param("vulnId") Long vulnId);
}
