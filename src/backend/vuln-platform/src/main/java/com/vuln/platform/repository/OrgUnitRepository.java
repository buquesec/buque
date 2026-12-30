package com.vuln.platform.repository;

import com.vuln.platform.domain.OrgUnit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface OrgUnitRepository extends JpaRepository<OrgUnit, Long> {
    List<OrgUnit> findAllByOrderBySortOrderAsc();

    java.util.Optional<OrgUnit> findByCode(String code);

    boolean existsByParentId(Long parentId);

    @Query("""
            SELECT COUNT(o) > 0 FROM OrgUnit o
            WHERE o.name = :name
              AND ((:parentId IS NULL AND o.parentId IS NULL) OR o.parentId = :parentId)
              AND (:excludeId IS NULL OR o.id <> :excludeId)
            """)
    boolean existsSiblingWithSameName(
            @Param("parentId") Long parentId,
            @Param("name") String name,
            @Param("excludeId") Long excludeId);
}
