package com.vuln.platform.repository;

import com.vuln.platform.domain.IngestSkipLog;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IngestSkipLogRepository extends JpaRepository<IngestSkipLog, Long> {
}
