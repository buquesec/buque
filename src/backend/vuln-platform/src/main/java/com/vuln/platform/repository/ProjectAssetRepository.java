package com.vuln.platform.repository;

import com.vuln.platform.domain.ProjectAsset;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ProjectAssetRepository extends JpaRepository<ProjectAsset, Long> {

    Optional<ProjectAsset> findByCode(String code);

    boolean existsByOwnerDeptId(Long ownerDeptId);
}
