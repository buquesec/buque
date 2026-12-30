package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkflowVersion;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface WorkflowVersionRepository extends JpaRepository<WorkflowVersion, Long> {

    List<WorkflowVersion> findByWorkflowIdOrderByVersionNoDesc(Long workflowId);

    Optional<WorkflowVersion> findByWorkflowIdAndStatus(Long workflowId, String status);

    Optional<WorkflowVersion> findFirstByWorkflowIdAndStatusOrderByVersionNoDesc(Long workflowId, String status);

    Optional<WorkflowVersion> findByIdAndWorkflowId(Long id, Long workflowId);

    int countByWorkflowId(Long workflowId);

    void deleteByWorkflowId(Long workflowId);
}
