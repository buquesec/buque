package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkOrderAttachment;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface WorkOrderAttachmentRepository extends JpaRepository<WorkOrderAttachment, Long> {
    List<WorkOrderAttachment> findByWorkOrderIdOrderByIdAsc(Long workOrderId);

    long countByWorkOrderIdAndStageCode(Long workOrderId, String stageCode);
}
