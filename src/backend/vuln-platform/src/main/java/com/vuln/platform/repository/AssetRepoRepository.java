package com.vuln.platform.repository;

import com.vuln.platform.domain.AssetRepo;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AssetRepoRepository extends JpaRepository<AssetRepo, Long> {

    List<AssetRepo> findByScopeTypeAndScopeIdOrderByIdAsc(String scopeType, Long scopeId);
}
