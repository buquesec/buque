package com.vuln.platform.repository;

import com.vuln.platform.domain.OpenQueryKeyScope;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface OpenQueryKeyScopeRepository extends JpaRepository<OpenQueryKeyScope, Long> {

    List<OpenQueryKeyScope> findByKeyId(Long keyId);
}
