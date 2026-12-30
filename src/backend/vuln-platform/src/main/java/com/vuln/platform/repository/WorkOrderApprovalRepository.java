package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkOrderApproval;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface WorkOrderApprovalRepository extends JpaRepository<WorkOrderApproval, Long> {
    List<WorkOrderApproval> findByWorkOrderIdOrderByCreatedAtDesc(Long workOrderId);
}
