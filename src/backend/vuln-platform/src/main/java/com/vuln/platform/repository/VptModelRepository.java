package com.vuln.platform.repository;

import com.vuln.platform.domain.VptModel;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VptModelRepository extends JpaRepository<VptModel, Short> {
}
