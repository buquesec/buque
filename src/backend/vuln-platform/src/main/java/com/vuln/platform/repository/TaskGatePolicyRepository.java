package com.vuln.platform.repository;

import com.vuln.platform.domain.TaskGatePolicy;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface TaskGatePolicyRepository extends JpaRepository<TaskGatePolicy, Long> {

    List<TaskGatePolicy> findByEnabledTrueOrderByIdAsc();

    List<TaskGatePolicy> findAllByOrderByIdDesc();
}
