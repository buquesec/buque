package com.vuln.platform.repository;

import com.vuln.platform.domain.StatsRefreshState;
import org.springframework.data.jpa.repository.JpaRepository;

public interface StatsRefreshStateRepository extends JpaRepository<StatsRefreshState, String> {
}