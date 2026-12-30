package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnListCount;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VulnListCountRepository extends JpaRepository<VulnListCount, String> {
}
