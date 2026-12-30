package com.vuln.platform.repository;

import com.vuln.platform.domain.OpenQueryKey;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface OpenQueryKeyRepository extends JpaRepository<OpenQueryKey, Long> {

    Optional<OpenQueryKey> findByKeyHash(String keyHash);

    List<OpenQueryKey> findAllByOrderByIssuedAtDesc();

    List<OpenQueryKey> findByUserIdAndStatus(Long userId, String status);

    List<OpenQueryKey> findByIntegrationIdAndStatus(Long integrationId, String status);
}
