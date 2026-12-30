package com.vuln.platform.repository;

import com.vuln.platform.domain.TaskGateTriggerLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface TaskGateTriggerLogRepository extends JpaRepository<TaskGateTriggerLog, Long>,
        JpaSpecificationExecutor<TaskGateTriggerLog> {

    long countByPolicyId(Long policyId);

    @Query("select l.policyId, count(l) from TaskGateTriggerLog l group by l.policyId")
    List<Object[]> countGroupedByPolicyId();
}
