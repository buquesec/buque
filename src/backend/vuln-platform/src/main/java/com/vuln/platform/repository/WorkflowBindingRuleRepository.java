package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkflowBindingRule;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface WorkflowBindingRuleRepository extends JpaRepository<WorkflowBindingRule, Long> {

    List<WorkflowBindingRule> findAllByOrderByPriorityAscIdAsc();

    List<WorkflowBindingRule> findByWorkflowId(Long workflowId);

    boolean existsByOrgUnitId(Long orgUnitId);

    void deleteByWorkflowId(Long workflowId);
}
