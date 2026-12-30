package com.vuln.platform.repository;

import com.vuln.platform.domain.VptRun;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface VptRunRepository extends JpaRepository<VptRun, Long> {

    Optional<VptRun> findFirstByStatusOrderByIdDesc(String status);
}
