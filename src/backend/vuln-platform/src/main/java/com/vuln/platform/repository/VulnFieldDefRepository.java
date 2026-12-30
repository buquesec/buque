package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnFieldDef;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VulnFieldDefRepository extends JpaRepository<VulnFieldDef, Long> {
    Optional<VulnFieldDef> findByFieldKey(String fieldKey);

    boolean existsByFieldKey(String fieldKey);

    List<VulnFieldDef> findAllByOrderBySortOrderAscIdAsc();

    List<VulnFieldDef> findByEnabledTrueOrderBySortOrderAscIdAsc();
}
