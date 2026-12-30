package com.vuln.platform.repository;

import com.vuln.platform.domain.StatsRefreshRequest;
import org.springframework.data.jpa.repository.JpaRepository;

public interface StatsRefreshRequestRepository extends JpaRepository<StatsRefreshRequest, StatsRefreshRequest.Key> {
}
