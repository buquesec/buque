package com.vuln.platform.repository;

import com.vuln.platform.domain.SourceType;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface SourceTypeRepository extends JpaRepository<SourceType, Long> {
    Optional<SourceType> findByCode(String code);

    List<SourceType> findByEnabledTrueOrderBySortOrderAscIdAsc();
}
