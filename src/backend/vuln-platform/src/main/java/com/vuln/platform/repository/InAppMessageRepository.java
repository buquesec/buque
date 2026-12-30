package com.vuln.platform.repository;

import com.vuln.platform.domain.InAppMessage;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

public interface InAppMessageRepository extends JpaRepository<InAppMessage, Long>, JpaSpecificationExecutor<InAppMessage> {

    long countByUserIdAndReadAtIsNull(Long userId);

    Optional<InAppMessage> findByIdAndUserId(Long id, Long userId);

    List<InAppMessage> findTop8ByUserIdAndReadAtIsNullOrderByCreatedAtDesc(Long userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("update InAppMessage m set m.readAt = :now where m.userId = :userId and m.readAt is null")
    int markAllRead(@Param("userId") Long userId, @Param("now") OffsetDateTime now);
}
