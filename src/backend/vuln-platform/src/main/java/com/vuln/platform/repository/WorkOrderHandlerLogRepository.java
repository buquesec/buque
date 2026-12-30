package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkOrderHandlerLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface WorkOrderHandlerLogRepository extends JpaRepository<WorkOrderHandlerLog, Long> {

    List<WorkOrderHandlerLog> findByWorkOrderIdOrderByCreatedAtAscIdAsc(Long workOrderId);

    List<WorkOrderHandlerLog> findByWorkOrderIdInOrderByWorkOrderIdAscCreatedAtAscIdAsc(java.util.Collection<Long> workOrderIds);
}
