package com.vuln.platform.repository;

import com.vuln.platform.domain.KevCve;
import org.springframework.data.jpa.repository.JpaRepository;

public interface KevCveRepository extends JpaRepository<KevCve, String> {
}
